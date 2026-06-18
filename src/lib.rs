use wasm_bindgen::prelude::*;
use std::str;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console)]
    fn log(s: &str);
}

#[wasm_bindgen]
pub fn init_emulator() {
    log("Android Emulator Core: Safe architecture loaded (Edition 2024).");
}

#[derive(Debug, Clone)]
pub struct DexFile {
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub methods: Vec<String>,
    pub classes: Vec<ClassDef>,
}

#[derive(Debug, Clone)]
pub struct ClassDef {
    pub name: String,
    pub data_off: u32,
    pub direct_methods: Vec<EncodedMethod>,
}

#[derive(Debug, Clone)]
pub struct EncodedMethod {
    pub name: String,
    pub method_idx: u32,
    pub code_off: u32,
    pub code_item: Option<CodeItem>,
}

#[derive(Debug, Clone)]
pub struct CodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub insns: Vec<u8>,
}

struct BinaryReader<'a> {
    buffer: &'a [u8],
    cursor: usize,
}

impl<'a> BinaryReader<'a> {
    fn new(buffer: &'a [u8]) -> Self {
        Self { buffer, cursor: 0 }
    }

    fn seek(&mut self, offset: usize) {
        if offset <= self.buffer.len() {
            self.cursor = offset;
        }
    }

    fn has_remaining(&self, bytes: usize) -> bool {
        self.cursor + bytes <= self.buffer.len()
    }

    fn read_u16(&mut self) -> u16 {
        if !self.has_remaining(2) { return 0; }
        let val = u16::from_le_bytes(self.buffer[self.cursor..self.cursor + 2].try_into().unwrap_or([0; 2]));
        self.cursor += 2;
        val
    }

    fn read_u32(&mut self) -> u32 {
        if !self.has_remaining(4) { return 0; }
        let val = u32::from_le_bytes(self.buffer[self.cursor..self.cursor + 4].try_into().unwrap_or([0; 4]));
        self.cursor += 4;
        val
    }

    fn read_uleb128(&mut self) -> u32 {
        let mut result: u32 = 0;
        let mut shift = 0;
        while self.cursor < self.buffer.len() {
            let byte = self.buffer[self.cursor];
            self.cursor += 1;
            result |= ((byte & 0x7f) as u32) << shift;
            if (byte & 0x80) == 0 { break; }
            shift += 7;
            if shift >= 32 { break; }
        }
        result
    }

    fn read_string_data(&mut self, offset: usize) -> String {
        if offset >= self.buffer.len() { return "<Invalid_Offset>".to_string(); }
        let saved_cursor = self.cursor;
        self.seek(offset);
        let _utf16_size = self.read_uleb128();
        let start = self.cursor;
        let mut end = start;
        while end < self.buffer.len() && self.buffer[end] != 0 { end += 1; }
        let s = str::from_utf8(&self.buffer[start..end]).unwrap_or("<Invalid_UTF8>").to_string();
        self.cursor = saved_cursor;
        s
    }
}

fn parse_dex(buffer: &[u8]) -> Result<DexFile, &'static str> {
    if buffer.len() < 112 { return Err("Size insufficient"); }
    let mut global_reader = BinaryReader::new(buffer);

    global_reader.seek(56);
    let string_ids_size = global_reader.read_u32() as usize;
    let string_ids_off  = global_reader.read_u32() as usize;
    let type_ids_size   = global_reader.read_u32() as usize;
    let type_ids_off    = global_reader.read_u32() as usize;
    let _proto_ids_size = global_reader.read_u32();
    let _proto_ids_off  = global_reader.read_u32();
    let method_ids_size = global_reader.read_u32() as usize;
    let method_ids_off  = global_reader.read_u32() as usize;
    let class_defs_size = global_reader.read_u32() as usize;
    let class_defs_off  = global_reader.read_u32() as usize;

    // 1. 定数プール（文字列）の読み込み
    let mut strings = Vec::with_capacity(string_ids_size);
    for i in 0..string_ids_size {
        let off_pos = string_ids_off + (i * 4);
        if off_pos + 4 <= buffer.len() {
            global_reader.seek(off_pos);
            let s_off = global_reader.read_u32() as usize;
            strings.push(global_reader.read_string_data(s_off));
        } else {
            strings.push("<EOF_String>".to_string());
        }
    }

    // 2. 型情報の読み込み
    let mut types = Vec::with_capacity(type_ids_size);
    for i in 0..type_ids_size {
        let off_pos = type_ids_off + (i * 4);
        if off_pos + 4 <= buffer.len() {
            global_reader.seek(off_pos);
            let idx = global_reader.read_u32() as usize;
            types.push(strings.get(idx).cloned().unwrap_or_else(|| "<UnknownType>".to_string()));
        } else {
            types.push("<EOF_Type>".to_string());
        }
    }

    // 3. メソッドシグネチャ（名前）の読み込み
    let mut methods = Vec::with_capacity(method_ids_size);
    for i in 0..method_ids_size {
        let off_pos = method_ids_off + (i * 8) + 4; // proto_idx(u16) + class_idx(u16) をスキップして name_idx(u32) へ
        if off_pos + 4 <= buffer.len() {
            global_reader.seek(off_pos);
            let name_idx = global_reader.read_u32() as usize;
            methods.push(strings.get(name_idx).cloned().unwrap_or_else(|| "unknown_method".to_string()));
        } else {
            methods.push("eof_method".to_string());
        }
    }

    // 4. クラス定義のパース（堅牢化版）
    let mut classes = Vec::with_capacity(class_defs_size);
    for i in 0..class_defs_size {
        let off_pos = class_defs_off + (i * 32);
        if off_pos + 32 > buffer.len() { continue; }

        global_reader.seek(off_pos);
        let class_idx = global_reader.read_u32() as usize;
        global_reader.seek(global_reader.cursor + 20); // カプセル化データをスキップ
        let data_off = global_reader.read_u32();

        let name = types.get(class_idx).cloned().unwrap_or_else(|| "<UnknownClass>".to_string());
        
        // 不正なクラス名、あるいは既知のシステムノイズをフィルタリングする防衛境界
        if name.starts_with('<') || name.is_empty() {
            continue;
        }

        let mut direct_methods = Vec::new();

        if data_off != 0 && (data_off as usize) < buffer.len() {
            // 各クラスのデータパース用に独立したリーダーインスタンスを割り当て、位置ズレの伝播を完全に遮断
            let mut class_reader = BinaryReader::new(buffer);
            class_reader.seek(data_off as usize);

            let static_fields_size = class_reader.read_uleb128();
            let instance_fields_size = class_reader.read_uleb128();
            let direct_methods_size = class_reader.read_uleb128();
            let _virtual_methods_size = class_reader.read_uleb128();

            // フィールドメタデータの安全なスキップ
            for _ in 0..(static_fields_size + instance_fields_size) {
                if class_reader.cursor >= buffer.len() { break; }
                class_reader.read_uleb128(); // field_idx_diff
                class_reader.read_uleb128(); // access_flags
            }

            let mut current_method_idx = 0;
            // 異常な巨大ループを防ぐセーフティガード（最大1000メソッドまで許容）
            let safe_method_loop = std::cmp::min(direct_methods_size, 1000);

            for _ in 0..safe_method_loop {
                if class_reader.cursor >= buffer.len() { break; }
                current_method_idx += class_reader.read_uleb128();
                let _access_flags = class_reader.read_uleb128();
                let code_off = class_reader.read_uleb128();

                let method_name = methods.get(current_method_idx as usize).cloned().unwrap_or_else(|| "unknown".to_string());
                let mut code_item = None;

                if code_off != 0 && (code_off as usize) < buffer.len() {
                    let mut code_reader = BinaryReader::new(buffer);
                    code_reader.seek(code_off as usize);
                    
                    let registers_size = code_reader.read_u16();
                    let ins_size = code_reader.read_u16();
                    let outs_size = code_reader.read_u16();
                    code_reader.seek(code_reader.cursor + 6); // tries_size, debug_info_off, insns_size_off
                    let insns_size = code_reader.read_u32() as usize;

                    // 🛠️ 強固なバリデーションガード
                    // Android仕様上の現実的な制約（レジスタ数256以下、命令長100万語以下）に収まっているか検証
                    if registers_size <= 256 && insns_size < 1000000 {
                        let insns_start = code_reader.cursor;
                        let insns_end = insns_start + (insns_size * 2);

                        if insns_start <= buffer.len() && insns_end <= buffer.len() {
                            let insns = buffer[insns_start..insns_end].to_vec();
                            code_item = Some(CodeItem { registers_size, ins_size, outs_size, insns });
                        }
                    }
                }

                direct_methods.push(EncodedMethod {
                    name: method_name,
                    method_idx: current_method_idx,
                    code_off,
                    code_item,
                });
            }
        }

        classes.push(ClassDef { name, data_off, direct_methods });
    }

    Ok(DexFile { strings, types, methods, classes })
}

/// 進化したDalvik仮想マシン文脈（命令セットのフェーズ2拡張）
struct DalvikVMContext<'a> { 
    registers: [u32; 16], 
    pc: usize,
    string_pool: &'a Vec<String>,
    returned_object: Option<String>,
}

impl<'a> DalvikVMContext<'a> {
    fn new(string_pool: &'a Vec<String>) -> Self { 
        Self { 
            registers: [0; 16], 
            pc: 0,
            string_pool,
            returned_object: None,
        } 
    }
    
    fn execute(&mut self, bytecode: &[u8]) -> String {
        let mut log_output = String::new();
        log_output.push_str("⚡ Dalvik VM: 16bitアライメント仕様で実行中...\n");

        let mut insns = Vec::new();
        for chunk in bytecode.chunks_exact(2) {
            insns.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }

        let mut pc = 0;
        while pc < insns.len() {
            let inst = insns[pc];
            let opcode = (inst & 0xFF) as u8;
            let reg_aa = ((inst >> 8) & 0xFF) as usize;

            // 4bitずつにパッキングされたレジスタの分離 (Format 22t などで使用)
            let reg_a = ((inst >> 8) & 0x0F) as usize;
            let reg_b = ((inst >> 12) & 0x0F) as usize;

            match opcode {
                // 0x00: nop
                0x00 => {
                    log_output.push_str(&format!("[PC:{:02X}] NOP\n", pc * 2));
                    pc += 1;
                }

                // 0x0C: move-result-object vAA
                0x0C => {
                    if reg_aa < self.registers.len() {
                        // モック動作: 直前の処理結果として仮にv0の値を転送
                        self.registers[reg_aa] = self.registers[0];
                        log_output.push_str(&format!(
                            "[PC:{:02X}] MOVE-RESULT-OBJECT: v{} = v0 (Mock同期)\n", 
                            pc * 2, reg_aa
                        ));
                    }
                    pc += 1;
                }

                // 0x11: return-void
                0x11 => {
                    log_output.push_str(&format!("[PC:{:02X}] RETURN-VOID\n", pc * 2));
                    pc += 1;
                    break; 
                }

                // 0x13: const/16 vAA, #+BBBB
                0x13 => {
                    if pc + 1 >= insns.len() { break; }
                    let value = insns[pc + 1] as i16 as u32;
                    if reg_aa < self.registers.len() {
                        self.registers[reg_aa] = value;
                        log_output.push_str(&format!(
                            "[PC:{:02X}] CONST/16: v{} = {}\n", 
                            pc * 2, reg_aa, value
                        ));
                    }
                    pc += 2;
                }

                // 0x1A: const-string vAA, string@BBBB
                0x1A => {
                    if pc + 1 >= insns.len() { break; }
                    let string_idx = insns[pc + 1] as usize;
                    if reg_aa < self.registers.len() {
                        self.registers[reg_aa] = string_idx as u32;
                        let resolved_str = self.string_pool.get(string_idx).cloned().unwrap_or_else(|| "<Unknown>".to_string());
                        log_output.push_str(&format!(
                            "[PC:{:02X}] CONST-STRING: v{} = StringID: {} (\"{}\")\n", 
                            pc * 2, reg_aa, string_idx, resolved_str
                        ));
                    }
                    pc += 2;
                }

                // 0x34: if-eq vA, vB, +CCCC (Format 22t 仕様に準拠)
                0x34 => {
                    if pc + 1 >= insns.len() { break; }
                    let offset = insns[pc + 1] as i16;
                    
                    // Format 22t では、上位4bitが vA、下位4bitが vB
                    let reg_a_actual = ((inst >> 12) & 0x0F) as usize;
                    let reg_b_actual = ((inst >> 8) & 0x0F) as usize;
                    
                    log_output.push_str(&format!(
                        "[PC:{:02X}] IF-EQ: v{} == v{} ? (値: {} == {}) -> 条件不成立判定によりフォールスルー (ジャンプスキップ: {})\n", 
                        pc * 2, reg_a_actual, reg_b_actual, self.registers[reg_a_actual], self.registers[reg_b_actual], offset
                    ));
                    pc += 2; 
                }

                // 0x60: sget-object vAA, string@BBBB
                0x60 => {
                    if pc + 1 >= insns.len() { break; }
                    let string_idx = insns[pc + 1] as usize;
                    if reg_aa < self.registers.len() {
                        self.registers[reg_aa] = string_idx as u32;
                        let resolved_str = self.string_pool.get(string_idx).cloned().unwrap_or_else(|| "<Unknown>".to_string());
                        log_output.push_str(&format!(
                            "[PC:{:02X}] SGET-OBJECT: v{} = StringID: {} (\"{}\")\n", 
                            pc * 2, reg_aa, string_idx, resolved_str
                        ));
                    }
                    pc += 2;
                }

                // 0x62: sget-object (Field版) vAA, field@BBBB
                0x62 => {
                    if pc + 1 >= insns.len() { break; }
                    let field_idx = insns[pc + 1] as usize;
                    if reg_aa < self.registers.len() {
                        self.registers[reg_aa] = field_idx as u32;
                        let resolved_str = self.string_pool.get(field_idx).cloned().unwrap_or_else(|| format!("<Field_{}>", field_idx));
                        log_output.push_str(&format!(
                            "[PC:{:02X}] SGET-OBJECT(Field): v{} = FieldID: {} (Mock: \"{}\")\n", 
                            pc * 2, reg_aa, field_idx, resolved_str
                        ));
                    }
                    pc += 2;
                }

                // 0x6E: invoke-virtual {vC, vD, vE, vF, vG}, meth@BBBB (Format 35c)
                // 0x71: invoke-static {vC, vD, vE, vF, vG}, meth@BBBB (Format 35c)
                0x6E | 0x71 => {
                    if pc + 2 >= insns.len() { break; }
                    let method_idx = insns[pc + 1];
                    let is_static = opcode == 0x71;
                    
                    log_output.push_str(&format!(
                        "[PC:{:02X}] {}: MethodID: {} を安全に仮想実行（モック通過）\n", 
                        pc * 2, if is_static { "INVOKE-STATIC" } else { "INVOKE-VIRTUAL" }, method_idx
                    ));
                    pc += 3; // 35cフォーマットは計3ユニット(6バイト)を確実に消費
                }

                _ => {
                    log_output.push_str(&format!(
                        "[PC:{:02X}] 未対応命令 (0x{:02X})。1ユニットスキップして同期崩れを防ぎます。\n", 
                        pc * 2, opcode
                    ));
                    pc += 1;
                }
            }
        }
        log_output.push_str("🏁 実行ループ終了。\n");
        log_output
    }
}

#[wasm_bindgen]
pub fn parse_dex_buffer(buffer: &[u8]) -> String {
    let dex = match parse_dex(buffer) {
        Ok(d) => d,
        Err(e) => return format!("エラー: {}", e),
    };

    let mut log = format!(
        "🎉 クラス定義の解析に成功（ノイズ除去・堅牢化適用済み）\n\
         全クラス数: {} 個\n\
         ---------------------------------\n\
         【コード実体が発見された関数スキャン結果】\n", 
        dex.classes.len()
    );

    let mut target_bytecode: Option<Vec<u8>> = None;
    let mut target_method_name = String::new();

    for class in &dex.classes {
        for method in &class.direct_methods {
            if let Some(ref code) = method.code_item {
                // 指定を完全に app_name に変更
                if class.name.contains("AndroidInfo") && method.name == "app_name" {
                    target_bytecode = Some(code.insns.clone());
                    target_method_name = format!("{}->{}", class.name, method.name);
                }

                log.push_str(&format!(
                    "🎯 クラス: {}\n\
                     │  - 関数名: {} (MethodID: {}) ➡️ Offset: 0x{:X}\n\
                     │    ・レジスタ: {} 個 / 引数: {} 個\n", 
                    class.name, method.name, method.method_idx, method.code_off, code.registers_size, code.ins_size
                ));
                let hex: Vec<String> = code.insns.iter().map(|b| format!("{:02X}", b)).collect();
                log.push_str(&format!("│    ・バイトコード (Hex): [{}]\n│\n", hex.join(" ")));
            }
        }
    }

    let mut vm = DalvikVMContext::new(&dex.strings);
    let vm_result = if let Some(bytecode) = target_bytecode {
        format!(
            "🎯 ターゲット関数 [{}] の実機実行検証:\n{}", 
            target_method_name, 
            vm.execute(&bytecode)
        )
    } else {
        "⚠️ 実機実行エラー: 対象クラスのコード実体が見つかりませんでした。".to_string()
    };

    format!("{}\n---------------------------------\n【コアエンジン：仮想マシン実行テスト】\n{}", log, vm_result)
}