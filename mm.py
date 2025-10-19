import os
import json
import uuid
import secrets
import boto3
from hashlib import sha256
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from charm.toolbox.pairinggroup import PairingGroup, GT
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
from charm.core.engine.util import objectToBytes

# -----------------------------
# AWS CONFIG
# -----------------------------
AWS_ACCESS_KEY_ID = "AKIATML5LGJQTUQWWPRY"
AWS_SECRET_ACCESS_KEY = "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"
AWS_REGION = "eu-north-1"
S3_BUCKET_NAME = "bucket1minicloud"

# -----------------------------
# HASH FUNCTIONS
# -----------------------------
def hash_function_1(data):
    return sha256(data.encode()).hexdigest()

def hash_function_2(data):
    return sha256((data + "maskey").encode()).hexdigest()

# -----------------------------
# SYSTEM SETUP
# -----------------------------
def setup(parasec=128):
    p = secrets.randbits(parasec)
    g = secrets.randbelow(p - 2) + 2
    x = secrets.randbelow(p - 2) + 2
    y = secrets.randbelow(p - 2) + 2
    z = secrets.randbelow(p - 2) + 2

    beta1 = pow(g, x, p)
    beta2 = pow(g, y, p)
    beta3 = pow(g, z, p)

    pubpara = {
        'g': g,
        'H1': 'hash_function_1',
        'H2': 'hash_function_2',
        'beta1': beta1,
        'beta2': beta2,
        'beta3': beta3,
        'p': p
    }

    maskey = {'x': x, 'y': y, 'z': z}
    return pubpara, maskey

def setup_cpabe():
    group = PairingGroup('SS512')
    cpabe = CPabe_BSW07(group)
    pk, msk = cpabe.setup()
    return group, cpabe, pk, msk

# -----------------------------
# ACCESS POLICY PARSER
# -----------------------------
def parse_access_policy(policy: str):
    policy = policy.replace("(", " ( ").replace(")", " ) ")
    tokens = policy.split()

    def parse(tokens):
        stack = []
        i = 0
        while i < len(tokens):
            token = tokens[i].lower()
            if token == '(':
                sub_expr, j = parse(tokens[i + 1:])
                stack.append(sub_expr)
                i += j + 1
            elif token == ')':
                break
            elif token in ('and', 'or'):
                stack.append(token.upper())
            else:
                stack.append({'attr': token})
            i += 1

        while len(stack) > 1:
            left = stack.pop(0)
            op = stack.pop(0)
            right = stack.pop(0)
            node = {'op': op, 'children': [left, right]}
            stack.insert(0, node)
        return (stack[0], i)

    try:
        tree, _ = parse(tokens)
        return tree
    except Exception:
        return {'error': 'Invalid policy format', 'raw': policy}

# -----------------------------
# AES ENCRYPTION
# -----------------------------
def aes_encrypt(key: bytes, file_bytes: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(file_bytes) + padder.finalize()
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded_data) + encryptor.finalize()
    return iv + ct

# -----------------------------
# KEYWORD ENCRYPTION
# -----------------------------
def encrypt_keywords(keywords: list, a: int, pubpara: dict) -> dict:
    p = pubpara['p']
    encrypted_keywords = {}
    for kw in keywords:
        h = int(hash_function_1(kw), 16)
        encrypted_keywords[kw] = pow(h, a, p)
    return encrypted_keywords

# -----------------------------
# ENCRYPT FILE
# -----------------------------
def encrypt_file(group, pubpara, maskey, pk, cpabe, access_policy: str, file_bytes: bytes, keywords: list) -> str:
    # 1️⃣ Random GT element for AES key derivation
    M = group.random(GT)
    symkey = sha256(str(M).encode()).digest()

    # 2️⃣ AES encrypt the file
    cdoc = aes_encrypt(symkey, file_bytes)

    # 3️⃣ Encrypt keywords
    ckw = encrypt_keywords(keywords, maskey['x'], pubpara)

    # 4️⃣ CP-ABE encrypt M
    ckey_dict = cpabe.encrypt(pk, M, access_policy)

    # 5️⃣ Serialize Ckey as single string using objectToBytes
    ckey_bytes = objectToBytes(ckey_dict, group)
    ckey_hex = ckey_bytes.hex()

    # 6️⃣ Serialize AES ciphertext
    cdoc_hex = cdoc.hex()

    # 7️⃣ Build JSON
    CT = {
        "Cdoc": cdoc_hex,
        "Ckey": ckey_hex,       # single string representation
        "Ckw": ckw,
        "AccessTree": parse_access_policy(access_policy)
    }

    return json.dumps(CT, indent=4)

# -----------------------------
# SAVE / UPLOAD
# -----------------------------
def save_locally(data_bytes, file_path):
    os.makedirs("encrypted_files", exist_ok=True)
    local_path = os.path.join("encrypted_files", os.path.basename(file_path) + ".enc.json")
    with open(local_path, "wb") as f:
        f.write(data_bytes)
    print(f"✅ Saved locally: {local_path}")
    return local_path

def upload_to_s3(bucket_name, object_key, data_bytes):
    try:
        s3 = boto3.client(
            's3',
            aws_access_key_id=AWS_ACCESS_KEY_ID,
            aws_secret_access_key=AWS_SECRET_ACCESS_KEY,
            region_name=AWS_REGION
        )
        s3.put_object(
            Bucket=bucket_name,
            Key=object_key,
            Body=data_bytes,
            ContentType="application/json"
        )
        print(f"✅ Uploaded to S3: https://{bucket_name}.s3.{AWS_REGION}.amazonaws.com/{object_key}")
    except (BotoCoreError, ClientError) as e:
        print(f"❌ S3 upload failed: {e}")

# -----------------------------
# MAIN
# -----------------------------
def main():
    pubpara, maskey = setup(128)
    group, cpabe, pk, msk = setup_cpabe()
    print("🔐 Systems initialized (MaSKey + CP-ABE).")

    file_path = input("Enter file path to encrypt: ").strip()
    if not os.path.isfile(file_path):
        print("❌ File not found.")
        return

    with open(file_path, "rb") as f:
        file_bytes = f.read()

    keywords_input = input("Enter keywords (comma separated): ")
    keywords = [kw.strip() for kw in keywords_input.split(",") if kw.strip()]

    access_policy = input("Enter access policy (e.g. 'confidential AND project OR admin'): ")

    ciphertext_json = encrypt_file(group, pubpara, maskey, pk, cpabe, access_policy, file_bytes, keywords)
    json_data = ciphertext_json.encode()

    save_locally(json_data, file_path)
    object_key = f"encrypted/{uuid.uuid4().hex}_{os.path.basename(file_path)}.enc.json"
    upload_to_s3(S3_BUCKET_NAME, object_key, json_data)

if __name__ == "__main__":
    main()
