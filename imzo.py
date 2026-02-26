import sys
from PyQt5.QtWidgets import *
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.backends import default_backend


class SignatureApp(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Raqamli Imzo Dasturi")
        self.setGeometry(300, 200, 500, 400)
        self.initUI()

    def initUI(self):
        layout = QVBoxLayout()

        self.file_label = QLabel("Fayl tanlanmagan")
        layout.addWidget(self.file_label)

        btn_select = QPushButton("Fayl tanlash")
        btn_select.clicked.connect(self.select_file)
        layout.addWidget(btn_select)

        btn_generate = QPushButton("Kalitlarni yaratish")
        btn_generate.clicked.connect(self.generate_keys)
        layout.addWidget(btn_generate)

        btn_sign = QPushButton("Imzo yaratish")
        btn_sign.clicked.connect(self.sign_file)
        layout.addWidget(btn_sign)

        btn_verify = QPushButton("Imzoni tekshirish")
        btn_verify.clicked.connect(self.verify_signature)
        layout.addWidget(btn_verify)

        self.result = QTextEdit()
        layout.addWidget(self.result)

        self.setLayout(layout)
        self.file_path = None

    def select_file(self):
        file_name, _ = QFileDialog.getOpenFileName(self, "Fayl tanlash")
        if file_name:
            self.file_path = file_name
            self.file_label.setText(file_name)

    def generate_keys(self):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )

        public_key = private_key.public_key()

        # Private key save
        with open("private_key.pem", "wb") as f:
            f.write(private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()
            ))

        # Public key save
        with open("public_key.pem", "wb") as f:
            f.write(public_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo
            ))

        self.result.append("✅ Kalitlar yaratildi va saqlandi.")

    def sign_file(self):
        if not self.file_path:
            self.result.append("❌ Avval fayl tanlang")
            return

        with open("private_key.pem", "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(), password=None, backend=default_backend()
            )

        with open(self.file_path, "rb") as f:
            data = f.read()

        signature = private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        with open("signature.sig", "wb") as f:
            f.write(signature)

        self.result.append("✅ Imzo yaratildi (signature.sig).")

    def verify_signature(self):
        if not self.file_path:
            self.result.append("❌ Avval fayl tanlang")
            return

        with open("public_key.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(
                f.read(), backend=default_backend()
            )

        with open(self.file_path, "rb") as f:
            data = f.read()

        with open("signature.sig", "rb") as f:
            signature = f.read()

        try:
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            self.result.append("✅ Imzo TO‘G‘RI")
        except:
            self.result.append("❌ Imzo NOTO‘G‘RI")


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = SignatureApp()
    window.show()
    sys.exit(app.exec_())
