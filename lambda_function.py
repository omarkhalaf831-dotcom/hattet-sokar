
import os
import json
import uuid
import hmac
import hashlib
import base64
import secrets
import boto3
import urllib.request
import urllib.parse
from decimal import Decimal
from datetime import datetime, timezone, timedelta

# =========================
# Configuration
# =========================

TABLE_NAME = os.environ.get("TABLE_NAME", "HattetSokar").strip()
AUTH_SECRET = os.environ.get("AUTH_SECRET", "").strip()
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()

dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(TABLE_NAME)

TOKEN_DAYS = 30
PIN_ITERATIONS = 310000


# =========================
# Helpers
# =========================

def response(status_code, data):
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json; charset=utf-8"
        },
        "body": json.dumps(data, ensure_ascii=False, default=str)
    }


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def normalize_phone(phone):
    phone = str(phone or "").strip()
    phone = phone.replace(" ", "").replace("-", "")

    if phone.startswith("+"):
        phone = phone[1:]

    if phone.startswith("0020"):
        phone = phone[4:]
    elif phone.startswith("20") and len(phone) > 11:
        phone = phone[2:]

    return phone


def hash_pin(pin, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode("utf-8"),
        bytes.fromhex(salt),
        PIN_ITERATIONS
    ).hex()


def make_token(patient_id, phone):
    payload = {
        "patient_id": patient_id,
        "phone": phone,
        "exp": int(
            (datetime.now(timezone.utc) +
             timedelta(days=TOKEN_DAYS)).timestamp()
        )
    }

    encoded = base64.urlsafe_b64encode(
        json.dumps(payload).encode()
    ).decode().rstrip("=")

    signature = hmac.new(
        AUTH_SECRET.encode(),
        encoded.encode(),
        hashlib.sha256
    ).hexdigest()

    return encoded + "." + signature


def verify_token(token):
    try:
        encoded, signature = token.split(".", 1)

        expected = hmac.new(
            AUTH_SECRET.encode(),
            encoded.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(signature, expected):
            return None

        padded = encoded + "=" * (-len(encoded) % 4)
        payload = json.loads(
            base64.urlsafe_b64decode(padded)
        )

        if payload["exp"] < int(datetime.now(timezone.utc).timestamp()):
            return None

        return payload

    except Exception:
        return None


def get_authenticated_patient(event):
    headers = event.get("headers") or {}
    auth = headers.get("authorization") or headers.get("Authorization") or ""

    if not auth.startswith("Bearer "):
        return None

    token = auth[7:].strip()
    payload = verify_token(token)

    if not payload:
        return None

    result = table.get_item(
        Key={
            "pk": "PHONE#" + payload["phone"],
            "sk": "PROFILE"
        }
    )

    profile = result.get("Item")

    if not profile:
        return None

    if profile.get("patient_id") != payload.get("patient_id"):
        return None

    return profile


def send_telegram_message(chat_id, message):
    if not TELEGRAM_BOT_TOKEN or not chat_id:
        return False

    try:
        url = (
            "https://api.telegram.org/bot"
            + TELEGRAM_BOT_TOKEN
            + "/sendMessage"
        )

        data = urllib.parse.urlencode({
            "chat_id": str(chat_id),
            "text": message
        }).encode()

        req = urllib.request.Request(url, data=data)

        with urllib.request.urlopen(req, timeout=8) as result:
            return result.status == 200

    except Exception as error:
        print("Telegram error:", str(error))
        return False


def glucose_advice(level):
    if level < 55:
        return (
            "تنبيه مهم: انخفاض شديد في السكر!\n"
            "إذا كان المريض واعيًا وقادرًا على البلع، "
            "يتناول 15-20 جرامًا من السكر سريع الامتصاص "
            "ويعيد القياس بعد 15 دقيقة.\n"
            "إذا كان فاقد الوعي أو لا يستطيع البلع، "
            "لا تعطوه أي شيء عن طريق الفم واطلبوا الإسعاف فورًا."
        ), "critical"

    if level < 70:
        return (
            "انخفاض في السكر.\n"
            "إذا كان المريض واعيًا وقادرًا على البلع، "
            "يتناول 15 جرامًا من السكر سريع الامتصاص "
            "ويعيد القياس بعد 15 دقيقة.\n"
            "إذا استمر الانخفاض، كرر الإجراء واطلب المساعدة الطبية."
        ), "low"

    if level > 250:
        return (
            "ارتفاع في السكر.\n"
            "اشرب الماء إذا لم يكن هناك مانع طبي، "
            "واتبع خطة الطبيب المقررة للتعامل مع الارتفاع.\n"
            "لا تأخذ جرعة أنسولين إضافية عشوائيًا.\n"
            "إذا وُجد قيء أو ألم بالبطن أو تنفس سريع أو تشوش، "
            "اطلب الرعاية الطبية العاجلة."
        ), "high"

    return (
        "القراءة مسجلة.\n"
        "استمر في متابعة السكر حسب الخطة التي حددها الطبيب."
    ), "normal"


def save_record(patient_id, record_type, data):
    timestamp = now_iso()

    item = {
        "pk": "PATIENT#" + patient_id,
        "sk": record_type + "#" + timestamp + "#" + uuid.uuid4().hex,
        "created_at": timestamp,
        "record_type": record_type
    }

    item.update(data)
    table.put_item(Item=item)

    return item


def get_history(patient_id, limit=500):
    result = table.query(
        KeyConditionExpression=(
            boto3.dynamodb.conditions.Key("pk").eq(
                "PATIENT#" + patient_id
            )
        ),
        ScanIndexForward=False,
        Limit=limit
    )

    return result.get("Items", [])


def calculate_90_day_summary(items):
    cutoff = datetime.now(timezone.utc) - timedelta(days=90)

    readings = []

    for item in items:
        if item.get("record_type") != "READING":
            continue

        try:
            created = datetime.fromisoformat(
                item["created_at"].replace("Z", "+00:00")
            )

            if created >= cutoff:
                readings.append(float(item["glucose_level"]))

        except Exception:
            continue

    if not readings:
        return {
            "reading_count_90_days": 0,
            "avg_90_days": None,
            "estimated_hba1c": None
        }

    average = sum(readings) / len(readings)

    # Estimated HbA1c only, not a laboratory result.
    estimated = (average + 46.7) / 28.7

    return {
        "reading_count_90_days": len(readings),
        "avg_90_days": round(average, 1),
        "estimated_hba1c": round(estimated, 1)
    }


# =========================
# Main Lambda Handler
# =========================

def lambda_handler(event, context):

    try:
        if not AUTH_SECRET:
            return response(500, {
                "success": False,
                "status_msg": "AUTH_SECRET غير مضبوط في Lambda."
            })

        body = event.get("body", {})

        if isinstance(body, str):
            body = json.loads(body) if body else {}

        if not isinstance(body, dict):
            return response(400, {
                "success": False,
                "status_msg": "بيانات الطلب غير صحيحة."
            })

        action = body.get("action", "").strip()

        # -------------------------
        # REGISTER
        # -------------------------

        if action == "register":

            phone = normalize_phone(body.get("patient_phone"))
            pin = str(body.get("pin", "")).strip()
            chat_id = str(body.get("caregiver_chat_id", "")).strip()
            patient_name = str(body.get("patient_name", "")).strip()

            if not phone.isdigit() or not 10 <= len(phone) <= 15:
                return response(400, {
                    "success": False,
                    "status_msg": "رقم الهاتف غير صحيح."
                })

            if not pin.isdigit() or not 4 <= len(pin) <= 8:
                return response(400, {
                    "success": False,
                    "status_msg": "كود الدخول يجب أن يكون من 4 إلى 8 أرقام."
                })

            if not chat_id:
                return response(400, {
                    "success": False,
                    "status_msg": "أدخل Telegram Chat ID الخاص بولي الأمر."
                })

            patient_id = str(uuid.uuid4())
            salt = secrets.token_hex(16)

            profile = {
                "pk": "PHONE#" + phone,
                "sk": "PROFILE",
                "patient_id": patient_id,
                "phone": phone,
                "patient_name": patient_name,
                "pin_salt": salt,
                "pin_hash": hash_pin(pin, salt),
                "caregiver_chat_id": chat_id,
                "created_at": now_iso()
            }

            try:
                table.put_item(
                    Item=profile,
                    ConditionExpression=(
                        "attribute_not_exists(pk) AND "
                        "attribute_not_exists(sk)"
                    )
                )

            except Exception as error:
                if "ConditionalCheckFailedException" in str(error):
                    return response(409, {
                        "success": False,
                        "status_msg": "هذا الرقم مسجل بالفعل. سجل الدخول بدلًا من إنشاء حساب جديد."
                    })
                raise

            token = make_token(patient_id, phone)

            return response(200, {
                "success": True,
                "status_msg": "تم إنشاء الحساب بنجاح.",
                "token": token,
                "patient_name": patient_name
            })

        # -------------------------
        # LOGIN
        # -------------------------

        if action == "login":

            phone = normalize_phone(body.get("patient_phone"))
            pin = str(body.get("pin", "")).strip()

            if not phone or not pin:
                return response(400, {
                    "success": False,
                    "status_msg": "أدخل رقم الهاتف وكود الدخول."
                })

            result = table.get_item(
                Key={
                    "pk": "PHONE#" + phone,
                    "sk": "PROFILE"
                }
            )

            profile = result.get("Item")

            if not profile:
                return response(401, {
                    "success": False,
                    "status_msg": "رقم الهاتف أو كود الدخول غير صحيح."
                })

            calculated = hash_pin(pin, profile["pin_salt"])

            if not hmac.compare_digest(
                calculated,
                profile["pin_hash"]
            ):
                return response(401, {
                    "success": False,
                    "status_msg": "رقم الهاتف أو كود الدخول غير صحيح."
                })

            token = make_token(
                profile["patient_id"],
                phone
            )

            return response(200, {
                "success": True,
                "status_msg": "تم تسجيل الدخول بنجاح.",
                "token": token,
                "patient_name": profile.get("patient_name", "")
            })

        # -------------------------
        # All remaining actions require login
        # -------------------------

        profile = get_authenticated_patient(event)

        if not profile:
            return response(401, {
                "success": False,
                "status_msg": "انتهت جلسة الدخول أو لم يتم تسجيل الدخول. سجل الدخول مرة أخرى."
            })

        patient_id = profile["patient_id"]
        chat_id = profile.get("caregiver_chat_id")

        # -------------------------
        # SAVE GLUCOSE READING
        # -------------------------

        if action == "save_reading":

            try:
                level = float(body.get("glucose_level"))
            except Exception:
                return response(400, {
                    "success": False,
                    "status_msg": "أدخل قراءة سكر صحيحة."
                })

            if not 20 <= level <= 600:
                return response(400, {
                    "success": False,
                    "status_msg": "القراءة خارج النطاق المقبول."
                })

            meal_time = str(body.get("meal_time", "")).strip()

            advice, status = glucose_advice(level)

            item = save_record(
                patient_id,
                "READING",
                {
                    "glucose_level": Decimal(str(level)),
                    "meal_time": meal_time,
                    "status": status
                }
            )

            message = (
                "🍬 حتة سكر - قراءة جديدة\n\n"
                + "المريض: " + profile.get("patient_name", "مريض") + "\n"
                + "القراءة: " + str(level) + " mg/dL\n"
                + "التوقيت: " + (meal_time or "غير محدد") + "\n\n"
                + advice
            )

            telegram_sent = send_telegram_message(
                chat_id,
                message
            )

            return response(200, {
                "success": True,
                "status_msg": "تم حفظ القراءة بنجاح.",
                "action": status,
                "advice": advice,
                "telegram_sent": telegram_sent,
                "reading": item
            })

        # -------------------------
        # HISTORY
        # -------------------------

        if action == "history":

            items = get_history(patient_id)

            summary = calculate_90_day_summary(items)

            return response(200, {
                "success": True,
                "status_msg": "تم تحميل السجل.",
                "history": items,
                "summary": summary
            })

        # -------------------------
        # SAVE HbA1c
        # -------------------------

        if action == "save_hba1c":

            try:
                value = float(body.get("hba1c_level"))
            except Exception:
                return response(400, {
                    "success": False,
                    "status_msg": "أدخل نتيجة تراكمية صحيحة."
                })

            if not 3 <= value <= 20:
                return response(400, {
                    "success": False,
                    "status_msg": "قيمة التراكمي غير صحيحة."
                })

            item = save_record(
                patient_id,
                "HBA1C",
                {
                    "hba1c_level": Decimal(str(value))
                }
            )

            return response(200, {
                "success": True,
                "status_msg": "تم حفظ نتيجة السكر التراكمي.",
                "record": item
            })

        # -------------------------
        # SAVE MEAL
        # -------------------------

        if action == "save_meal":

            description = str(
                body.get("description", "")
            ).strip()

            image_base64 = body.get("image_base64")

            # Images are NOT stored or analyzed in this version.
            # Only save a text record and notify the caregiver.

            item = save_record(
                patient_id,
                "MEAL",
                {
                    "description": description,
                    "image_attached": bool(image_base64)
                }
            )

            message = (
                "🍽️ حتة سكر - وجبة جديدة\n\n"
                + "المريض: " + profile.get("patient_name", "مريض") + "\n"
                + "الوصف: " + (description or "تم إرسال صورة وجبة.")
                + "\n\n"
                + "تم تسجيل الوجبة، ولم يتم تحليل الصورة."
            )

            telegram_sent = send_telegram_message(
                chat_id,
                message
            )

            return response(200, {
                "success": True,
                "status_msg": "تم تسجيل الوجبة.",
                "telegram_sent": telegram_sent,
                "record": item
            })

        # -------------------------
        # PROFILE
        # -------------------------

        if action == "profile":

            return response(200, {
                "success": True,
                "profile": {
                    "patient_name": profile.get("patient_name", ""),
                    "phone": profile.get("phone", ""),
                    "created_at": profile.get("created_at", "")
                }
            })

        return response(400, {
            "success": False,
            "status_msg": "الأمر المطلوب غير معروف."
        })

    except Exception as error:

        print("Lambda error:", str(error))

        return response(500, {
            "success": False,
            "status_msg": "حصل خطأ داخلي. راجع CloudWatch Logs."
        })
