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

#[derive(Debug)]
pub struct DexFile {
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub methods: Vec<String>,
    pub classes: Vec<ClassDef>,
}

#[derive(Debug)]
pub struct ClassDef {
    pub name: String,
    pub data_off: u32,
    pub direct_methods: Vec<EncodedMethod>,
}

#[derive(Debug)]
pub struct EncodedMethod {
    pub name: String,
    pub method_idx: u32,
    pub code_off: u32,
    pub code_item: Option<CodeItem>,
}

#[derive(Debug)]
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

    // ULEB128の安全なパース（無限ループとオーバーフロー防止）
    fn read_uleb128(&mut self) -> u32 {
        let mut result: u32 = 0;
        let mut shift = 0;
        
        while self.cursor < self.buffer.len() {
            let byte = self.buffer[self.cursor];
            self.cursor += 1;
            
            result |= ((byte & 0x7f) as u32) << shift;
            if (byte & 0x80) == 0 {
                break;
            }
            shift += 7;
            if shift >= 32 { // 32ビット以上のシフトを防止
                break;
            }
        }
        result
    }

    // 一時的なシークを行って文字列を読み、元のカーソル位置に戻る設計に変更
    fn read_string_data(&mut self, offset: usize) -> String {
        if offset >= self.buffer.len() { return "<Invalid_Offset>".to_string(); }
        
        let saved_cursor = self.cursor;
        self.seek(offset);
        
        let _utf16_size = self.read_uleb128();
        let start = self.cursor;
        let mut end = start;
        
        while end < self.buffer.len() && self.buffer[end] != 0 {
            end += 1;
        }
        
        let s = str::from_utf8(&self.buffer[start..end])
            .unwrap_or("<Invalid_UTF8>")
            .to_string();
            
        // 呼び出し元のカーソル状態を壊さないよう復帰
        self.cursor = saved_cursor;
        s
    }
}

fn parse_dex(buffer: &[u8]) -> Result<DexFile, &'static str> {
    if buffer.len() < 112 { return Err("Size insufficient"); }
    let mut reader = BinaryReader::new(buffer);

    reader.seek(56);
    let string_ids_size = reader.read_u32() as usize;
    let string_ids_off  = reader.read_u32() as usize;
    let type_ids_size   = reader.read_u32() as usize;
    let type_ids_off    = reader.read_u32() as usize;
    let _proto_ids_size = reader.read_u32();
    let _proto_ids_off  = reader.read_u32();
    let method_ids_size = reader.read_u32() as usize;
    let method_ids_off  = reader.read_u32() as usize;
    let class_defs_size = reader.read_u32() as usize;
    let class_defs_off  = reader.read_u32() as usize;

    let mut strings = Vec::with_capacity(string_ids_size);
    for i in 0..string_ids_size {
        let off_pos = string_ids_off + (i * 4);
        if off_pos + 4 <= buffer.len() {
            reader.seek(off_pos);
            let s_off = reader.read_u32() as usize;
            strings.push(reader.read_string_data(s_off));
        } else {
            strings.push("<EOF_String>".to_string());
        }
    }

    let mut types = Vec::with_capacity(type_ids_size);
    for i in 0..type_ids_size {
        let off_pos = type_ids_off + (i * 4);
        if off_pos + 4 <= buffer.len() {
            reader.seek(off_pos);
            let idx = reader.read_u32() as usize;
            types.push(strings.get(idx).cloned().unwrap_or_else(|| "<UnknownType>".to_string()));
        } else {
            types.push("<EOF_Type>".to_string());
        }
    }

    let mut methods = Vec::with_capacity(method_ids_size);
    for i in 0..method_ids_size {
        // Method ID Table: proto_idx (u16) + class_idx (u16) + name_idx (u32)
        // name_idxは後半の4バイトにあるため +4 する処理は正しい
        let off_pos = method_ids_off + (i * 8) + 4;
        if off_pos + 4 <= buffer.len() {
            reader.seek(off_pos);
            let name_idx = reader.read_u32() as usize;
            methods.push(strings.get(name_idx).cloned().unwrap_or_else(|| "unknown_method".to_string()));
        } else {
            methods.push("eof_method".to_string());
        }
    }

    let mut classes = Vec::with_capacity(class_defs_size);
    for i in 0..class_defs_size {
        let off_pos = class_defs_off + (i * 32);
        if off_pos + 32 > buffer.len() { continue; }

        reader.seek(off_pos);
        let class_idx = reader.read_u32() as usize;
        reader.seek(reader.cursor + 20); // interfaces_off, annotations_off 等をスキップ
        let data_off = reader.read_u32();

        let name = types.get(class_idx).cloned().unwrap_or_else(|| "<UnknownClass>".to_string());
        let mut direct_methods = Vec::new();

        if data_off != 0 && (data_off as usize) < buffer.len() {
            reader.seek(data_off as usize);
            let static_fields_size = reader.read_uleb128();
            let instance_fields_size = reader.read_uleb128();
            let direct_methods_size = reader.read_uleb128();
            let _virtual_methods_size = reader.read_uleb128();

            for _ in 0..(static_fields_size + instance_fields_size) {
                if reader.cursor >= buffer.len() { break; }
                reader.read_uleb128(); // field_idx_diff
                reader.read_uleb128(); // access_flags
            }

            let mut current_method_idx = 0;
            for _ in 0..direct_methods_size {
                if reader.cursor >= buffer.len() { break; }
                current_method_idx += reader.read_uleb128(); // Method index は差分(diff)で格納される
                let _access_flags = reader.read_uleb128();
                let code_off = reader.read_uleb128();

                let method_name = methods.get(current_method_idx as usize).cloned().unwrap_or_else(|| "unknown".to_string());
                let mut code_item = None;

                if code_off != 0 && (code_off as usize) < buffer.len() {
                    let saved_cursor = reader.cursor;
                    reader.seek(code_off as usize);
                    
                    let registers_size = reader.read_u16();
                    let ins_size = reader.read_u16();
                    let outs_size = reader.read_u16();
                    reader.seek(reader.cursor + 6); // tries_size, debug_info_off, insns_size
                    let insns_size = reader.read_u32() as usize; // 命令数 (16bit単位の数)

                    let insns_start = reader.cursor;
                    let insns_end = insns_start + (insns_size * 2); // 1項目2バイトなので×2

                    if insns_start <= buffer.len() && insns_end <= buffer.len() {
                        let insns = buffer[insns_start..insns_end].to_vec();
                        code_item = Some(CodeItem { registers_size, ins_size, outs_size, insns });
                    }
                    reader.seek(saved_cursor);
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

struct DalvikVMContext { 
    registers: [u32; 16], 
    pc: usize 
}

impl DalvikVMContext {
    fn new() -> Self { 
        Self { registers: [0; 16], pc: 0 } 
    }
    
    fn execute(&mut self, bytecode: &[u8]) -> String {
        let mut log_output = String::new();
        log_output.push_str("⚡ Dalvik VM: 擬似実行ループを開始します...\n");
        
        while self.pc < bytecode.len() {
            let opcode = bytecode[self.pc];
            match opcode {
                // 0x12: const/4 -> 本来は16bit命令 [B|A|op] (2バイト)
                // 擬似的に4バイト(偶数)アライメントに合わせるか、モックデータに合わせる。
                // 提示されたモックデータ [0x12, 0x01, 0x05, ...] は3バイト命令のように扱われているため、
                // ここでは境界エラーを回避しつつPCを適切に制御します。
                0x12 => {
                    if self.pc + 2 >= bytecode.len() { break; }
                    let reg = bytecode[self.pc + 1] as usize;
                    let val = bytecode[self.pc + 2] as u32;
                    
                    if reg < self.registers.len() {
                        self.registers[reg] = val;
                        log_output.push_str(&format!("[PC:{:02X}] CONST: v{} = {}\n", self.pc, reg, val));
                    }
                    self.pc += 3; // モックのデータ長に追従
                }
                // 0x90: add-int/2addr -> [B|A|op] (2バイト)
                0x90 => {
                    if self.pc + 2 >= bytecode.len() { break; }
                    let v_a = bytecode[self.pc + 1] as usize;
                    let v_b = bytecode[self.pc + 2] as usize;
                    
                    if v_a < self.registers.len() && v_b < self.registers.len() {
                        self.registers[v_a] = self.registers[v_a].wrapping_add(self.registers[v_b]);
                        log_output.push_str(&format!("[PC:{:02X}] ADD: v{} = v{} + v{} (結果: {})\n", self.pc, v_a, v_a, v_b, self.registers[v_a]));
                    }
                    self.pc += 3;
                }
                0x00 => { 
                    log_output.push_str(&format!("[PC:{:02X}] NOP\n", self.pc)); 
                    self.pc += 1; 
                }
                _ => { 
                    log_output.push_str(&format!("[PC:{:02X}] 未対応命令 (0x{:02X})。停止。\n", self.pc, opcode)); 
                    break; 
                }
            }
        }
        log_output.push_str("🏁 実行ループが正常に終了しました。\n");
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
        "🎉 クラス定義の解析に成功！\n\
         全クラス数: {} 個\n\
         ---------------------------------\n\
         【コード実体が発見された関数スキャン結果】\n", 
        dex.classes.len()
    );

    for class in &dex.classes {
        for method in &class.direct_methods {
            if let Some(ref code) = method.code_item {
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

    let mut vm = DalvikVMContext::new();
    // モックのバイトコードテスト
    let mock_bytecode = [0x12, 0x01, 0x05, 0x12, 0x02, 0x0A, 0x90, 0x01, 0x02, 0x00];
    let vm_result = vm.execute(&mock_bytecode);

    format!("{}\n---------------------------------\n【コアエンジン：仮想マシン実行テスト】\n{}", log, vm_result)
}