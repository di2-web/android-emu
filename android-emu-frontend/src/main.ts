// RustでビルドしたWASMモジュールをインポート
import init, { init_emulator, parse_dex_buffer } from '../../pkg/android_emu_core.js';

const dropZone = document.getElementById('drop-zone') as HTMLDivElement;
const output = document.getElementById('output') as HTMLDivElement;

function logToScreen(message: string) {
  output.textContent = message;
}

async function start() {
  // 1. WASMランタイムの初期化
  logToScreen('WASMコアを初期化中...');
  await init(); 
  init_emulator(); // Rust側の初期化関数を叩く（コンソールに文字が出る）
  logToScreen('準備完了。Dex/Apkファイルをドロップしてください。');

  // 2. ドラッグ＆ドロップイベントのハンドリング
  dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.classList.add('dragover');
  });

  dropZone.addEventListener('dragleave', () => {
    dropZone.classList.remove('dragover');
  });

  dropZone.addEventListener('drop', async (e) => {
    e.preventDefault();
    dropZone.classList.remove('dragover');

    const file = e.dataTransfer?.files[0];
    if (!file) return;

    logToScreen(`ファイルを読み込み中: ${file.name} (${file.size} bytes)...`);

    // 3. ファイルを ArrayBuffer ➡️ Uint8Array (バイナリ配列) に変換
    const arrayBuffer = await file.arrayBuffer();
    const uint8Array = new Uint8Array(arrayBuffer);

    // 4. Rustコアの解析関数にバイナリを直接ぶん投げる
    logToScreen('RustコアでDexバイナリを解析中...');
    const result = parse_dex_buffer(uint8Array);

    // 5. Rustからの解析結果を画面に表示
    logToScreen(result);
  });
}

start().catch(err => {
  logToScreen(`初期化エラー: ${err}`);
});