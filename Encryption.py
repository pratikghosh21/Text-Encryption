import tkinter as tk
from tkinter import ttk, messagebox
import base64
import os 

from Cryptodome.PublicKey import RSA
from Cryptodome.Cipher import PKCS1_OAEP, AES, DES
from Cryptodome.Util.Padding import pad 
from Cryptodome.Random import get_random_bytes


def _pad_bytes(data_bytes, block_size):
    return pad(data_bytes, block_size)


FIXED_AES_IV = b'1122334455667788' 
FIXED_AES_KEY_LEN = 16 

FIXED_DES_IV = b'12123434' 
FIXED_DES_KEY_LEN = 8 

def aes_encrypt_func(text_to_encrypt: str, secret_key_text: str) -> str:
    key_bytes = secret_key_text[:FIXED_AES_KEY_LEN].ljust(FIXED_AES_KEY_LEN, '\0').encode('utf-8')
    cipher = AES.new(key_bytes, AES.MODE_CBC, FIXED_AES_IV)
    plaintext_bytes = text_to_encrypt.encode('utf-8')
    padded_plaintext_bytes = _pad_bytes(plaintext_bytes, AES.block_size)
    encrypted_bytes = cipher.encrypt(padded_plaintext_bytes)
    
    return base64.b64encode(encrypted_bytes).decode('utf-8')

def des_encrypt_func(text_to_encrypt: str, secret_key_text: str) -> str:
    key_bytes = secret_key_text[:FIXED_DES_KEY_LEN].ljust(FIXED_DES_KEY_LEN, '\0').encode('utf-8')
    cipher = DES.new(key_bytes, DES.MODE_CBC, FIXED_DES_IV)
    plaintext_bytes = text_to_encrypt.encode('utf-8')
    padded_plaintext_bytes = _pad_bytes(plaintext_bytes, DES.block_size)
    encrypted_bytes = cipher.encrypt(padded_plaintext_bytes)

    return base64.b64encode(encrypted_bytes).decode('utf-8')

def rsa_encrypt_func(plaintext: str) -> tuple:
    key = RSA.generate(2048) 
    public_key = key.publickey() 
    
    private_key_pem = key.export_key().decode('utf-8')
    public_key_pem = public_key.export_key().decode('utf-8')
    
    cipher = PKCS1_OAEP.new(public_key)
    plaintext_bytes = plaintext.encode('utf-8')
    
    max_plaintext_len = public_key.size_in_bytes() - 42 
    if len(plaintext_bytes) > max_plaintext_len:
        raise ValueError(
            f"Message too long for direct RSA encryption. Max: {max_plaintext_len} bytes. "
            f"Your message: {len(plaintext_bytes)} bytes. "
            f"For larger data, use hybrid encryption (e.g., AES for data, RSA for AES key)."
        )

    encrypted_bytes = cipher.encrypt(plaintext_bytes)
    encrypted_text_b64 = base64.b64encode(encrypted_bytes).decode('utf-8')

    return encrypted_text_b64, public_key_pem, private_key_pem


class EncryptionApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Text Encryption")
        self.root.geometry("600x600") 
        self.root.resizable(True, True) 

        self.style = ttk.Style()
        self.style.configure("Error.TLabel", foreground="red", font=('Arial', 10, 'bold'))
        self.style.configure("Info.TLabel", foreground="blue", font=('Arial', 10))
        self.style.configure("Warning.TLabel", foreground="orange", font=('Arial', 10, 'bold'))
        self.style.configure("TButton", font=('Arial', 10, 'bold'))
        self.style.configure("TRadiobutton", font=('Arial', 10))
        self.style.configure("TLabel", font=('Arial', 10))

        self.create_widgets()
        self.set_status("Enter text and key, then choose an algorithm to encrypt.", is_warning=False)

    def set_status(self, message, is_error=False, is_warning=False):
        style_name = "Error.TLabel" if is_error else ("Warning.TLabel" if is_warning else "Info.TLabel")
        self.status_label.config(text=message, style=style_name)

    def create_widgets(self):
        main_frame = ttk.Frame(self.root, padding="15")
        main_frame.pack(expand=True, fill='both')

        label_text = ttk.Label(main_frame, text="Enter text to encrypt:", font=("Arial", 12))
        label_text.pack(pady=5, anchor='w')

        self.entry_text = tk.Text(main_frame, height=5, wrap='word') 
        self.entry_text.pack(fill='x', padx=0, pady=5) 
        
        text_scroll = ttk.Scrollbar(main_frame, command=self.entry_text.yview)
        text_scroll.pack(side=tk.RIGHT, fill='y')
        self.entry_text.config(yscrollcommand=text_scroll.set)
        
        ttk.Label(main_frame, text="Secret Key (for AES/DES only):", font=("Arial", 12)).pack(pady=5, anchor='w')
        self.key_input = ttk.Entry(main_frame, width=60) 
        self.key_input.pack(fill='x', padx=0, pady=5)

        ttk.Label(main_frame, text="Select Encryption Algorithm:", font=("Arial", 12)).pack(pady=10, anchor='w')
        self.selected_algorithm = tk.StringVar(value="AES")

        ttk.Radiobutton(main_frame, text="AES", variable=self.selected_algorithm, value="AES").pack(anchor='w', pady=2)
        ttk.Radiobutton(main_frame, text="DES", variable=self.selected_algorithm, value="DES").pack(anchor='w', pady=2)
        ttk.Radiobutton(main_frame, text="RSA", variable=self.selected_algorithm, value="RSA").pack(anchor='w', pady=2)

        encrypt_button = ttk.Button(main_frame, text="Encrypt", command=self.on_encrypt)
        encrypt_button.pack(pady=20)

        output_label_frame = ttk.LabelFrame(main_frame, text="Encryption Result", padding="10")
        output_label_frame.pack(fill='both', expand=True, padx=0, pady=10)

        self.output_text = tk.Text(output_label_frame, height=10, wrap='word', state='disabled')
        self.output_text.pack(fill='both', expand=True, padx=5, pady=5)
        ttk.Scrollbar(output_label_frame, command=self.output_text.yview).pack(side=tk.RIGHT, fill='y')
        self.output_text.config(yscrollcommand=lambda *args: self.output_text.yview(*args))

        self.status_label = ttk.Label(self.root, text="", anchor="w")
        self.status_label.pack(side=tk.BOTTOM, fill=tk.X, padx=10, pady=5)

    def on_encrypt(self):
        text = self.entry_text.get(1.0, tk.END).strip()
        key_input_val = self.key_input.get().strip()
        algorithm = self.selected_algorithm.get()

        self.output_text.config(state='normal') 
        self.output_text.delete(1.0, tk.END) 
        self.output_text.config(state='disabled') 

        if not text:
            self.set_status("Input Error: Please enter some text to encrypt.", is_error=True)
            return

        self.set_status(f"Encrypting with {algorithm}...", is_warning=False)
        
        try:
            if algorithm == 'AES':
                if not key_input_val:
                    self.set_status("Input Error: Please enter a secret key for AES encryption.", is_error=True)
                    return
                encrypted_result = aes_encrypt_func(text, key_input_val)
                self.display_result(encrypted_result, f"Encrypted Text (AES - Base64):")
                self.set_status("AES encryption complete.", is_warning=False)
            elif algorithm == 'DES':
                if not key_input_val:
                    self.set_status("Input Error: Please enter a secret key for DES encryption.", is_error=True)
                    return
                encrypted_result = des_encrypt_func(text, key_input_val)
                self.display_result(encrypted_result, f"Encrypted Text (DES - Base64):")
                self.set_status("DES encryption complete.", is_warning=False)
            elif algorithm == 'RSA':
                encrypted_result, public_key_pem, private_key_pem = rsa_encrypt_func(text)
                
                output_content = (
                    f"Encrypted Text (RSA - Base64):\n{encrypted_result}\n\n"
                    f"--- RSA Public Key ---\n{public_key_pem}\n\n"
                    f"--- RSA Private Key (KEEP THIS ABSOLUTELY SECRET!) ---\n{private_key_pem}\n\n"
                )
                self.display_result(output_content, "RSA Encryption Result:")
                self.set_status("RSA encryption complete (new key pair generated).", is_warning=False)
            else:
                self.set_status("Error: Unknown algorithm selected.", is_error=True)
        except ValueError as e:
            self.set_status(f"Encryption Error: {e}", is_error=True)
        except Exception as e:
            self.set_status(f"An unexpected error occurred: {e}", is_error=True)

    def display_result(self, content, title_label=""):
        self.output_text.config(state='normal')
        self.output_text.delete(1.0, tk.END)
        
        if title_label:
            self.output_text.insert(tk.END, f"{title_label}\n")
            self.output_text.insert(tk.END, "-" * len(title_label) + "\n\n")
        
        self.output_text.insert(tk.END, content)
        
        self.output_text.config(state='disabled')


if __name__ == "__main__":
    root = tk.Tk()
    app = EncryptionApp(root)
    root.mainloop()
