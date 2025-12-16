import os
import sys
from PyQt5.QtWidgets import *
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont

# 导入原有的解密类
from Crypto.Cipher import AES
from Crypto.Util import Counter
from hashlib import sha1

class AesEcbPBKDF1:
    def __init__(self):
        self.aes, self.count, self.sha1 = AES, Counter, sha1

    def getkey(self, password, salt, keylen, count):
        index, count = 1, count - 1
        hashval = self.sha1((password.encode('utf-8') if isinstance(password, str) else password) + salt).digest()
        for i in range(count - 1):
            hashval = self.sha1(hashval).digest()
        hashder = self.sha1(hashval).digest()
        while len(hashder) < keylen:
            hashder += self.sha1(bytes([index + 48]) + hashval).digest()
            index += 1
        return hashder[:keylen]

    def decrypt(self, data, password, salt, keylen=16, count=100):
        return self.aes.new(self.getkey(password, salt, keylen, count), self.aes.MODE_CTR, counter=self.count.new(64, suffix=b'\x00' * 8, little_endian=True)).decrypt(data)


# 解密线程类（避免界面卡顿）
class DecryptThread(QThread):
    log_signal = pyqtSignal(str)
    progress_signal = pyqtSignal(int)
    finished_signal = pyqtSignal()
    
    def __init__(self, folder_path):
        super().__init__()
        self.folder_path = folder_path
        self.pbkdf1 = AesEcbPBKDF1()
    
    def run(self):
        total_files = 0
        # 先统计文件数量
        for root, _, files in os.walk(self.folder_path):
            for file in files:
                if file.endswith('.ab'):
                    total_files += 1
        
        if total_files == 0:
            self.log_signal.emit("错误：在指定文件夹中未找到 .ab 文件！")
            self.finished_signal.emit()
            return
        
        self.log_signal.emit(f"找到 {total_files} 个 .ab 文件，开始解密...")
        
        processed = 0
        for root, _, files in os.walk(self.folder_path):
            for file in files:
                if file.endswith('.ab'):
                    file_path = os.path.join(root, file)
                    salt = file.replace('.ab', '').encode('utf-8')
                    
                    try:
                        with open(file_path, 'rb') as f:
                            file_bytes = f.read()
                        
                        decrypted_data = self.pbkdf1.decrypt(file_bytes, 'System.Byte[]', salt, 32, 100)
                        
                        with open(file_path, 'wb') as f:
                            f.write(decrypted_data)
                        
                        self.log_signal.emit(f"✓ 已解密: {file}")
                    except Exception as e:
                        self.log_signal.emit(f"✗ 解密失败 {file}: {str(e)}")
                    
                    processed += 1
                    progress = int((processed / total_files) * 100)
                    self.progress_signal.emit(progress)
        
        self.log_signal.emit("解密完成！")
        self.finished_signal.emit()


# 主窗口类
class DecryptWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.init_ui()
        
    def init_ui(self):
        self.setWindowTitle('AB 文件解密工具')
        self.setGeometry(300, 200, 700, 500)
        self.setStyleSheet("""
            QMainWindow {
                background-color: #f5f5f5;
            }
            QPushButton {
                background-color: #4CAF50;
                color: white;
                border: none;
                padding: 8px 16px;
                border-radius: 4px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #45a049;
            }
            QPushButton:disabled {
                background-color: #cccccc;
            }
            QTextEdit {
                background-color: white;
                border: 1px solid #ddd;
                border-radius: 4px;
                font-family: 'Consolas', 'Monaco', monospace;
            }
            QLineEdit {
                padding: 6px;
                border: 1px solid #ddd;
                border-radius: 4px;
            }
            QLabel {
                font-weight: bold;
            }
        """)
        
        # 中央部件
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        layout = QVBoxLayout(central_widget)
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # 标题
        title_label = QLabel("AB 文件批量解密工具")
        title_label.setAlignment(Qt.AlignCenter)
        title_font = QFont()
        title_font.setPointSize(16)
        title_font.setBold(True)
        title_label.setFont(title_font)
        title_label.setStyleSheet("color: #333; margin-bottom: 10px;")
        layout.addWidget(title_label)
        
        # 文件夹选择区域
        folder_layout = QHBoxLayout()
        folder_label = QLabel("文件夹路径:")
        self.folder_input = QLineEdit()
        self.folder_input.setPlaceholderText("请选择包含 .ab 文件的文件夹...")
        browse_btn = QPushButton("浏览...")
        browse_btn.clicked.connect(self.browse_folder)
        
        folder_layout.addWidget(folder_label)
        folder_layout.addWidget(self.folder_input, 1)
        folder_layout.addWidget(browse_btn)
        layout.addLayout(folder_layout)
        
        # 说明标签
        info_label = QLabel("说明：此工具会自动解密指定文件夹及其子文件夹中的所有 .ab 文件，使用文件名（不含扩展名）作为盐值。")
        info_label.setWordWrap(True)
        info_label.setStyleSheet("color: #666; padding: 8px; background-color: #e8f4f8; border-radius: 4px;")
        layout.addWidget(info_label)
        
        # 进度条
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        layout.addWidget(self.progress_bar)
        
        # 日志输出
        log_label = QLabel("解密日志:")
        layout.addWidget(log_label)
        
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        layout.addWidget(self.log_text, 1)  # 1 表示扩展
        
        # 按钮区域
        button_layout = QHBoxLayout()
        self.decrypt_btn = QPushButton("开始解密")
        self.decrypt_btn.clicked.connect(self.start_decrypt)
        self.decrypt_btn.setEnabled(False)
        
        self.clear_btn = QPushButton("清除日志")
        self.clear_btn.clicked.connect(self.clear_log)
        
        self.exit_btn = QPushButton("退出")
        self.exit_btn.clicked.connect(self.close)
        
        button_layout.addStretch()
        button_layout.addWidget(self.decrypt_btn)
        button_layout.addWidget(self.clear_btn)
        button_layout.addWidget(self.exit_btn)
        layout.addLayout(button_layout)
        
        # 状态栏
        self.statusBar().showMessage("就绪")
        
    def browse_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "选择文件夹")
        if folder:
            self.folder_input.setText(folder)
            self.decrypt_btn.setEnabled(True)
            self.log_text.append(f"已选择文件夹: {folder}")
            self.statusBar().showMessage(f"已选择文件夹: {folder}")
    
    def start_decrypt(self):
        folder_path = self.folder_input.text()
        if not folder_path or not os.path.exists(folder_path):
            QMessageBox.warning(self, "警告", "请选择有效的文件夹路径！")
            return
        
        # 禁用按钮，防止重复点击
        self.decrypt_btn.setEnabled(False)
        self.progress_bar.setValue(0)
        self.log_text.append("=" * 50)
        self.log_text.append("开始解密过程...")
        
        # 创建并启动解密线程
        self.decrypt_thread = DecryptThread(folder_path)
        self.decrypt_thread.log_signal.connect(self.update_log)
        self.decrypt_thread.progress_signal.connect(self.update_progress)
        self.decrypt_thread.finished_signal.connect(self.decrypt_finished)
        self.decrypt_thread.start()
    
    def update_log(self, message):
        self.log_text.append(message)
        # 自动滚动到底部
        self.log_text.verticalScrollBar().setValue(
            self.log_text.verticalScrollBar().maximum()
        )
    
    def update_progress(self, value):
        self.progress_bar.setValue(value)
    
    def decrypt_finished(self):
        self.decrypt_btn.setEnabled(True)
        self.statusBar().showMessage("解密完成")
        QMessageBox.information(self, "完成", "解密过程已完成！")
    
    def clear_log(self):
        self.log_text.clear()
        self.progress_bar.setValue(0)
        self.statusBar().showMessage("日志已清除")


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle('Fusion')  # 使用 Fusion 样式
    
    # 检查必要的库
    try:
        from Crypto.Cipher import AES
        from Crypto.Util import Counter
    except ImportError:
        QMessageBox.critical(None, "错误", "请安装 PyCryptodome 库：\npip install pycryptodome")
        sys.exit(1)
    
    window = DecryptWindow()
    window.show()
    sys.exit(app.exec_())