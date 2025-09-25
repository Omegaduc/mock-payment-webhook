# Standard library imports
import base64
import json
import logging
import random
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from urllib.parse import parse_qsl

# Third-party imports
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pkcs1_15
from Crypto.Util.Padding import pad, unpad

# Django imports
from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods

# Set up logging
logger = logging.getLogger(__name__)


@csrf_exempt
@require_http_methods(["POST"])
def webhook_callback(request):
    """
    Webhook receiver for payment and refund notifications
    """
    try:
        # Parse the incoming JSON payload
        payload = json.loads(request.body)
        
        # Extract transaction details
        transaction_details = payload.get('transactionDetails', {})
        tx_type = transaction_details.get('txType')
        
        # Generate random numbers for response
        merchant_reference_id = random.randint(100, 999)
        oxpay_txn_id = random.randint(10000000, 99999999)
        
        # Get the grabTxID as host_txn_id
        host_txn_id = transaction_details.get('grabTxID', '')
        
        # Get current timestamp in the required format
        current_timestamp = int(datetime.now().strftime('%Y%m%d%H%M%S'))
        
        if tx_type == 'PAYMENT':
            return handle_payment_webhook(payload, merchant_reference_id, oxpay_txn_id, host_txn_id, current_timestamp)
        elif tx_type == 'REFUND':
            return handle_refund_webhook(payload, merchant_reference_id, oxpay_txn_id, host_txn_id, current_timestamp)
        else:
            return JsonResponse({
                'error': 'Invalid transaction type'
            }, status=400)
            
    except json.JSONDecodeError:
        return JsonResponse({
            'error': 'Invalid JSON payload'
        }, status=400)
    except Exception as e:
        return JsonResponse({
            'error': f'Internal server error: {str(e)}'
        }, status=500)


def handle_payment_webhook(payload, merchant_reference_id, oxpay_txn_id, host_txn_id, current_timestamp):
    """
    Handle payment webhook and return formatted response
    """
    transaction_details = payload.get('transactionDetails', {})
    status_details = payload.get('statusDetails', {})
    
    # Determine transaction state based on status
    status = status_details.get('status', '')
    if status == 'SUCCESS':
        transaction_state = 'success'
    else:
        transaction_state = 'failed'
    
    # Get payment method and format it
    payment_method = transaction_details.get('paymentMethod', '')
    if payment_method == 'GPWALLET':
        payment_brand = 'GrabPay'
    elif payment_method == 'PAYNOW':
        payment_brand = 'PayNow'
    else:
        payment_brand = payment_method
    
    # Get amount and currency
    amount = transaction_details.get('amount', 0)
    currency = transaction_details.get('currency', 'SGD')
    
    response = {
        "headers": {
            "status_code": 0,
            "status_message": "SUCCESS",
            "gateway_response_datetime": current_timestamp
        },
        "body": {
            "merchant_reference_id": merchant_reference_id,
            "oxpay_txn_id": oxpay_txn_id,
            "host_txn_id": host_txn_id,
            "transaction_state": transaction_state,
            "payment_brand": payment_brand,
            "transaction_amount": amount,
            "transaction_currency": currency
        }
    }
    
    return JsonResponse(response)


def handle_refund_webhook(payload, merchant_reference_id, oxpay_txn_id, host_txn_id, current_timestamp):
    """
    Handle refund webhook and return formatted response
    """
    transaction_details = payload.get('transactionDetails', {})
    status_details = payload.get('statusDetails', {})
    
    # Determine transaction state based on status
    status = status_details.get('status', '')
    if status == 'SUCCESS':
        transaction_state = 'refunded'
    else:
        transaction_state = 'refund_failed'
    
    # Get payment method and format it
    payment_method = transaction_details.get('paymentMethod', '')
    if payment_method == 'GPWALLET':
        payment_brand = 'GrabPay'
    elif payment_method == 'PAYNOW':
        payment_brand = 'PayNow'
    else:
        payment_brand = payment_method
    
    # Get amounts and currency
    amount = transaction_details.get('amount', 0)
    refunded_amount = transaction_details.get('refundedAmount', 0)
    currency = transaction_details.get('currency', 'SGD')
    
    response = {
        "headers": {
            "status_code": 0,
            "status_message": "SUCCESS",
            "gateway_response_datetime": current_timestamp
        },
        "body": {
            "merchant_reference_id": merchant_reference_id,
            "oxpay_txn_id": oxpay_txn_id,
            "host_txn_id": host_txn_id,
            "transaction_state": transaction_state,
            "payment_brand": payment_brand,
            "oxpay_original_txn_id": oxpay_txn_id,  # Using same ID as original for simplicity
            "refund_amount": refunded_amount,
            "transaction_amount": amount,
            "transaction_currency": currency
        }
    }
    
    return JsonResponse(response)


def _load_rsa_private_key():
    """
    Load your RSA-2048 private key in PEM format.
    You can store it in settings.S2B_SIGNING_PRIVATE_KEY_PEM or load from a secure store.
    """
    pem = getattr(settings, "S2B_SIGNING_PRIVATE_KEY_PEM", None)
    if not pem:
        raise ValueError("RSA private key PEM not configured (settings.S2B_SIGNING_PRIVATE_KEY_PEM).")
    if isinstance(pem, bytes):
        key = RSA.import_key(pem)
    else:
        key = RSA.import_key(pem.encode("utf-8"))
    return key

def _rsa_decrypt_oaep(b64_ciphertext: str) -> bytes:
    """RSA OAEP decrypt base64 string -> bytes plaintext."""
    private_key = _load_rsa_private_key()
    cipher_rsa = PKCS1_OAEP.new(private_key)
    ct = base64.b64decode("".join(b64_ciphertext.split()))
    return cipher_rsa.decrypt(ct)

def _aes256cbc_decrypt_with_iv_prefix(b64_ciphertext: str, key32: bytes) -> bytes:
    """
    Try common scheme where IV = first 16 bytes of ciphertext.
    """
    raw = base64.b64decode("".join(b64_ciphertext.split()))
    if len(raw) < 16:
        raise ValueError("Ciphertext too short to contain IV.")
    iv, ct = raw[:16], raw[16:]
    cipher = AES.new(key32, AES.MODE_CBC, iv)
    pt_padded = cipher.decrypt(ct)
    return unpad(pt_padded, 16)

def _aes256cbc_decrypt_with_explicit_iv(b64_ciphertext: str, key32: bytes, iv16: bytes) -> bytes:
    raw = base64.b64decode("".join(b64_ciphertext.split()))
    cipher = AES.new(key32, AES.MODE_CBC, iv16)
    pt_padded = cipher.decrypt(raw)
    return unpad(pt_padded, 16)

def _maybe_parse_key_and_iv_from_rsa_plaintext(plain: bytes):
    """
    Some implementations return 'base64(key)|base64(iv)' or 'key:iv'.
    Accept '|', ':', or ',' as separators. Returns (key_bytes, iv_bytes) or (None, None).
    """
    try:
        txt = plain.decode("utf-8")
    except Exception:
        return (None, None)

    for sep in ["|", ":", ","]:
        if sep in txt:
            parts = txt.split(sep)
            if len(parts) == 2:
                k, v = parts
                try:
                    key_bytes = base64.b64decode(k)
                    iv_bytes = base64.b64decode(v)
                    if len(key_bytes) in (16, 24, 32) and len(iv_bytes) == 16:
                        return (key_bytes, iv_bytes)
                except Exception:
                    pass
    return (None, None)

def _kv_to_dict(kv: str):
    """
    Convert 'a=1&b=2' into dict; preserves duplicates by last-wins (common for gateways).
    """
    return dict(parse_qsl(kv, keep_blank_values=True))

@csrf_exempt
@require_http_methods(["POST"])
def encrypted_webhook_callback(request):
    """
    Decrypts OxPay/Grab-style encrypted notification:
    XML body with:
      <corpid>...</corpid>
      <notifyreq>Base64(AES-256-CBC(...))</notifyreq>
      <enc_key>Base64(RSA-2048-OAEP(random_key_or_key+iv))</enc_key>
    Returns JSON of the recovered fields.
    """
    try:
        # 1) Parse XML
        try:
            xml_root = ET.fromstring(request.body)
        except ET.ParseError:
            return JsonResponse({"error": "Invalid XML payload"}, status=400)

        corpid = (xml_root.findtext("corpid") or "").strip()
        notifyreq_b64 = (xml_root.findtext("notifyreq") or "").strip()
        enc_key_b64 = (xml_root.findtext("enc_key") or "").strip()

        if not notifyreq_b64 or not enc_key_b64:
            return JsonResponse({"error": "Missing notifyreq or enc_key"}, status=400)

        # 2) RSA-decrypt the random key (or key+iv)
        rsa_plain = _rsa_decrypt_oaep(enc_key_b64)

        # 3) Determine AES key + IV strategy
        #    A) If RSA plaintext contains explicit key+iv (both base64), use them.
        #    B) Else assume RSA plaintext is exactly a 32-byte AES key and IV is prefixed to ciphertext.
        key_bytes, iv_bytes = _maybe_parse_key_and_iv_from_rsa_plaintext(rsa_plain)

        if key_bytes and iv_bytes:
            if len(key_bytes) not in (16, 24, 32):
                raise ValueError("Unsupported AES key length from RSA plaintext.")
            if len(iv_bytes) != 16:
                raise ValueError("Invalid IV length from RSA plaintext.")
            pt = _aes256cbc_decrypt_with_explicit_iv(notifyreq_b64, key_bytes, iv_bytes)
        else:
            # Expect a 32-byte key for AES-256.
            if len(rsa_plain) != 32:
                # Some gateways left-pad / null-pad the key. Trim or validate as needed.
                # If it's longer but ends with zeros/newlines, try to strip.
                trimmed = rsa_plain.rstrip(b"\x00\r\n")
                if len(trimmed) in (16, 24, 32):
                    rsa_plain = trimmed
                else:
                    raise ValueError(f"Unexpected RSA plaintext length ({len(rsa_plain)} bytes).")
            pt = _aes256cbc_decrypt_with_iv_prefix(notifyreq_b64, rsa_plain)

        # 4) Unpadded plaintext is a querystring like 'amt=1.00&ccy=INR&...'
        kv = pt.decode("utf-8", errors="strict")
        data = _kv_to_dict(kv)

        return JsonResponse(
            {
                "status": "OK",
                "corpid": corpid,
                "raw": kv,
                "parsed": data,
            }
        )

        # try:
        #     txnid = data.get("txnid", "")[:16]
        #     # Generate your own ack reference (≤16 chars). Use txnid or a short id.
        #     ackref = (txnid or "ACK")[:16]

        #     # If everything verifies OK (hash/signature checks), send SUCCESS; else ERROR with reason.
        #     kv_resp = _build_kv_response(
        #         status="SUCCESS",
        #         ackref=ackref,
        #         txnid=txnid,
        #         # statusdesc optional for SUCCESS; include it when status="ERROR"
        #         # statusdesc="Hashing Error"
        #     )

        #     return _encrypted_xml_response(corpid=corpid, kv_plain=kv_resp)

        # except Exception as e:
        #     # On failure, return an ERROR response (still encrypted)
        #     kv_resp = _build_kv_response(
        #         status="ERROR",
        #         ackref="ACKERR",
        #         txnid=data.get("txnid","")[:16],
        #         statusdesc=str(e)[:100]  # don’t exceed X(100)
        #     )
        #     return _encrypted_xml_response(corpid=corpid, kv_plain=kv_resp)

    except ValueError as ve:
        logger.exception("Validation error in encrypted_webhook_callback")
        return JsonResponse({"error": str(ve)}, status=400)
    except Exception as e:
        logger.exception("Internal error in encrypted_webhook_callback")
        return JsonResponse({"error": f"Internal server error: {e}"}, status=500)


def _now_gmt8_str():
    # Format: DDMMYYYYHH24MiSS with GMT+8
    gmt8 = timezone(timedelta(hours=8))
    dt = datetime.now(gmt8)
    return dt.strftime("%d%m%Y%H%M%S")

def _rs256_sign(data_bytes: bytes) -> str:
    """Return Base64 signature (RSASSA-PKCS1-v1_5 + SHA-256)."""
    pem = getattr(settings, "S2B_SIGNING_PRIVATE_KEY_PEM", None)
    if not pem:
        raise ValueError("S2B_SIGNING_PRIVATE_KEY_PEM not configured.")
    key = RSA.import_key(pem.encode() if isinstance(pem, str) else pem)
    h = SHA256.new(data_bytes)
    sig = pkcs1_15.new(key).sign(h)
    return base64.b64encode(sig).decode()

def _aes256cbc_encrypt_with_iv_prefix(plain_bytes: bytes) -> str:
    """
    Encrypt with AES-256-CBC using the shared secret key.
    Returns Base64 of IV||ciphertext (IV prefixed).
    """
    k_b64 = getattr(settings, "S2B_SHARED_AES_KEY_B64", None)
    if not k_b64:
        raise ValueError("S2B_SHARED_AES_KEY_B64 not configured.")
    key = base64.b64decode(k_b64)
    if len(key) != 32:
        raise ValueError("Shared AES key must be 32 bytes (AES-256).")
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plain_bytes, 16))
    return base64.b64encode(iv + ct).decode()

def _build_kv_response(status: str, ackref: str, txnid: str, statusdesc: str | None = None) -> str:
    """
    Build the KV string in required order and include RS256 signature as 'sign'.
    Signing is performed over the string *without* the 'sign' pair.
    """
    parts = []
    parts.append(f"status={status}")  # SUCCESS or ERROR
    if statusdesc:
        parts.append(f"statusdesc={statusdesc}")
    parts.append(f"ackref={ackref}")  # your acknowledgement reference (<=16)
    parts.append(f"txnid={txnid}")    # echoed from notify
    parts.append(f"date={_now_gmt8_str()}")  # DDMMYYYYHH24MiSS (GMT+8)

    # Sign the current KV string
    to_sign = "&".join(parts).encode("utf-8")
    signature_b64 = _rs256_sign(to_sign)

    # Append signature as last field
    parts.append(f"sign={signature_b64}")
    return "&".join(parts)

def _encrypted_xml_response(corpid: str, kv_plain: str) -> HttpResponse:
    encrypted_b64 = _aes256cbc_encrypt_with_iv_prefix(kv_plain.encode("utf-8"))
    xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<xml>
  <corpid>{corpid}</corpid>
  <notify_resp>{encrypted_b64}</notify_resp>
</xml>"""
    return HttpResponse(xml, content_type="application/xml")