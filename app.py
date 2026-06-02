import streamlit as st
import pandas as pd
import hashlib
import base64
import re
import tempfile

from openpyxl import load_workbook

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature


# =========================================================
# NORMALIZE TEXT
# =========================================================

def normalize(text):

    text = str(text)

    text = text.lower()

    text = re.sub(r"\s+", " ", text)

    return text.strip()


# =========================================================
# CHECK APPROVAL FORMAT
# =========================================================

def check_approval(text):

    if text is None:
        return False

    text = normalize(text)

    pattern = r".+:\s*(ok|approved)$"

    return re.match(pattern, text)


# =========================================================
# FIND SHEET CONTAINING SIGNATURE
# =========================================================

def find_signature(file_path):

    wb = load_workbook(file_path)

    # Check if Digital Signature sheet exists
    if "Digital Signature" not in wb.sheetnames:
        return None

    ws = wb["Digital Signature"]

    signature = ws["A2"].value

    if signature is None or str(signature).strip() == "":
        return None

    return signature


# =========================================================
# GENERATE HASH AGAIN
# =========================================================

def generate_hash_from_excel(file_path):

    wb = load_workbook(
        file_path,
        data_only=False
    )

    collected = []

    # Sort sheet names
    for sheet_name in sorted(wb.sheetnames):

        # Skip signature sheet
        if sheet_name == "Digital Signature":
            continue

        ws = wb[sheet_name]

        # Add sheet name
        collected.append(f"---SHEET:{sheet_name}---")

        for row in ws.iter_rows():

            for cell in row:

                value = cell.value

                if value is None:
                    value = ""

                # Convert to string
                value = str(value).strip()

                # Normalize line breaks
                value = value.replace("\r", "")
                value = value.replace("\n", " ")

                # Normalize numeric values
                try:

                    numeric = float(value)

                    if numeric.is_integer():
                        value = str(int(numeric))

                except:
                    pass

                collected.append(value)

    content = "|".join(collected)

    hash_value = hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()

    return hash_value


# =========================================================
# VERIFY SIGNATURE
# =========================================================

def verify_signature(hash_value, signature_b64, public_key_text):

    signature = base64.b64decode(signature_b64)

    public_key = serialization.load_pem_public_key(
        public_key_text.encode()
    )

    try:

        public_key.verify(

            signature,

            hash_value.encode(),

            padding.PKCS1v15(),

            hashes.SHA256()
        )

        return True

    except InvalidSignature:

        return False


# =========================================================
# STREAMLIT UI
# =========================================================

st.title("Digital Signature Verification")

uploaded_file = st.file_uploader(
    "Upload Signed Excel File",
    type=["xlsx"]
)

uploaded_public_key = st.file_uploader(
    "Upload Public Key (.pem)",
    type=["pem"]
)

verify_button = st.button("Verify Signature")


# =========================================================
# VERIFY
# =========================================================

if verify_button:

    if uploaded_file is None:

        st.error("Please upload signed Excel file")

    elif uploaded_public_key is None:

        st.error("Please upload public key")

    else:

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".xlsx"
        ) as tmp:

            tmp.write(uploaded_file.read())

            temp_path = tmp.name

        try:

            # =============================================
            # FIND SIGNED SHEET
            # =============================================

            signature_b64 = find_signature(
                temp_path
            )

            if signature_b64 is None:

                st.error(
                    "No approved sheet/signature found"
                )

            else:

                

                # =========================================
                # GENERATE HASH AGAIN
                # =========================================

                hash_value = generate_hash_from_excel(
                    temp_path
                )

                

                # =========================================
                # VERIFY SIGNATURE
                # =========================================

                public_key_text = uploaded_public_key.read().decode()
                valid = verify_signature(
                    hash_value,
                    signature_b64,
                    public_key_text
                )

                if valid:

                    st.success(
                        "SIGNATURE VALID\n\n"
                        "File is authentic and unchanged"
                    )

                else:

                    st.error(
                        "SIGNATURE INVALID\n\n"
                        "File contents were modified "
                        "or wrong public key used"
                    )

        except Exception as e:

            st.error(str(e))