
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
import urllib.error

from decimal import Decimal
from datetime import datetime, timezone, timedelta

# ==========================================
# CONFIGURATION
# ==========================================

TABLE_NAME = os.environ.get("TABLE_NAME", "HattetSokar").strip()
AUTH_SECRET = os.environ.get("AUTH_SECRET", "").strip()
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.environ.get(
    "GEMINI_MODEL",
    "gemini-2.5-flash"
).strip()

FOOD_IMAGES_BUCKET = os.environ.get(
    "FOOD_IMAGES_BUCKET", ""
).strip()

dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(TABLE_NAME)
s3 = boto3.client("s3")

TOKEN_DAYS = 30
PIN_ITERATIONS = 310000
MAX_IMAGE_BYTES = 4 * 1024 * 1024


# ==========================================
# GENERAL HELPERS
# ==========================================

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

        if payload["exp"] < int(
            datetime.now(timezone.utc).timestamp()
        ):
            return None

        return payload

    except Exception:
        return None


def get_authenticated_patient(event):
    headers = event.get("headers") or {}

    auth = (
        headers.get("authorization")
        or headers.get("Authorization")
        or ""
    )

    if not auth.startswith("Bearer "):
        return None

    payload = verify_token(auth[7:].strip())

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


# ==========================================
# TELEGRAM
# ==========================================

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

        with urllib.request.urlopen(req, timeout=10) as result:
            return result.status == 200

    except Exception as error:
        print("Telegram error:", str(error))
        return False


# ==========================================
# GLUCOSE ADVICE
# ==========================================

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


# ==========================================
# DATABASE
# ==========================================

def save_record(patient_id, record_type, data):
    timestamp = now_iso()

    item = {
        "pk": "PATIENT#" + patient_id,
        "sk": (
            record_type + "#" +
            timestamp + "#" +
            uuid.uuid4().hex
        ),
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
    estimated = (average + 46.7) / 28.7

    return {
        "reading_count_90_days": len(readings),
        "avg_90_days": round(average, 1),
        "estimated_hba1c": round(estimated, 1)
    }


# ==========================================
# FOOD IMAGE ANALYSIS
# ==========================================

def analyze_food_image(image_base64, media_type):

    if not GEMINI_API_KEY:
        raise ValueError(
            "GEMINI_API_KEY غير مضبوط في Lambda."
        )

    allowed_types = [
        "image/jpeg",
        "image/png",
        "image/webp",
        "image/gif"
    ]

    if media_type not in allowed_types:
        raise ValueError("نوع الصورة غير مدعوم.")

    try:
        image_bytes = base64.b64decode(
            image_base64,
            validate=True
        )
    except Exception:
        raise ValueError("بيانات الصورة غير صحيحة.")

    if not image_bytes:
        raise ValueError("الصورة فارغة.")

    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise ValueError(
            "حجم الصورة كبير. حاول إرسال صورة أصغر."
        )

    image_data = base64.b64encode(
        image_bytes
    ).decode("utf-8")

    prompt = """
حلل صورة الطعام المرفقة.

أريد النتيجة باللغة العربية، وأرجع JSON فقط دون أي نص خارجه
وبالمفاتيح التالية:

{
  "food_name": "اسم الطعام المتوقع",
  "description": "وصف مختصر لما يظهر في الصورة",
  "estimated_carbs_g": 0,
  "uncertainty_note": "مدى عدم التأكد من التقدير"
}

قواعد مهمة:
- قدر كمية الكربوهيدرات الظاهرة في الوجبة تقديرًا تقريبيًا فقط.
- لا تفترض وزنًا أو حجمًا غير واضح في الصورة.
- إذا لم تستطع تحديد الطعام أو الكمية، وضح ذلك.
- لا تعطِ أي جرعات أنسولين أو تعليمات علاجية.
- أعد رقمًا تقريبيًا للكربوهيدرات أو null إذا تعذر التقدير.
- لا تعتبر الصورة بديلًا عن وزن الطعام أو الملصق الغذائي.
"""

    payload = {
        "contents": [
            {
                "role": "user",
                "parts": [
                    {
                        "inline_data": {
                            "mime_type": media_type,
                            "data": image_data
                        }
                    },
                    {
                        "text": prompt
                    }
                ]
            }
        ],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 700,
            "responseMimeType": "application/json"
        }
    }

    endpoint = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        + urllib.parse.quote(GEMINI_MODEL, safe="")
        + ":generateContent"
    )

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": GEMINI_API_KEY
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=45) as response:
            api_result = json.loads(
                response.read().decode("utf-8")
            )

    except urllib.error.HTTPError as error:
        error_body = error.read().decode(
            "utf-8", errors="replace"
        )
        print("Gemini API error:", error_body[:4000])
        raise Exception(
            "فشل تحليل الصورة من Gemini. راجع CloudWatch Logs."
        )

    except Exception as error:
        print("Gemini connection error:", str(error))
        raise Exception(
            "تعذر الاتصال بخدمة تحليل الصور."
        )

    candidates = api_result.get("candidates") or []
    if not candidates:
        print("Gemini returned no candidates:", json.dumps(api_result, ensure_ascii=False)[:3000])
        raise Exception("لم تُرجع خدمة Gemini نتيجة لتحليل الصورة.")

    parts = (
        candidates[0].get("content", {}).get("parts", [])
    )
    answer = "\\n".join(
        part.get("text", "")
        for part in parts
        if isinstance(part, dict) and part.get("text")
    ).strip()

    if not answer:
        print("Gemini response had no text:", json.dumps(api_result, ensure_ascii=False)[:3000])
        raise Exception("لم تصل نتيجة تحليل الصورة.")

    answer = answer.replace("```json", "").replace("```", "").strip()

    start_json = answer.find("{")
    end_json = answer.rfind("}")

    if start_json == -1 or end_json == -1:
        print("Unexpected Gemini response:", answer[:2000])
        raise Exception("نتيجة تحليل الصورة غير مفهومة.")

    try:
        result = json.loads(answer[start_json:end_json + 1])
    except json.JSONDecodeError as error:
        print("Gemini JSON parsing error:", str(error), answer[:2000])
        raise Exception("تعذر قراءة نتيجة تحليل الصورة.")

    food_name = str(
        result.get("food_name") or "وجبة غير محددة"
    )

    description = str(
        result.get("description") or "لم يتوفر وصف واضح."
    )

    uncertainty_note = str(
        result.get("uncertainty_note") or
        "التقدير تقريبي وقد لا يعكس الكمية الفعلية."
    )

    carbs = result.get("estimated_carbs_g")

    if carbs is not None:
        try:
            carbs = float(carbs)
            if carbs < 0 or carbs > 1000:
                carbs = None
        except (TypeError, ValueError):
            carbs = None

    return {
        "food_name": food_name,
        "description": description,
        "estimated_carbs_g": carbs,
        "uncertainty_note": uncertainty_note
    }, image_bytes


# ==========================================
# SAVE FOOD IMAGE TO PRIVATE S3
# ==========================================

def store_food_image(image_bytes, patient_id, media_type):

    if not FOOD_IMAGES_BUCKET:
        raise ValueError(
            "FOOD_IMAGES_BUCKET غير مضبوط في Lambda."
        )

    extension_map = {
        "image/jpeg": "jpg",
        "image/png": "png",
        "image/webp": "webp",
        "image/gif": "gif"
    }

    extension = extension_map.get(media_type)

    if not extension:
        raise ValueError("نوع الصورة غير مدعوم.")

    image_key = (
        "patient-meals/"
        + patient_id
        + "/"
        + uuid.uuid4().hex
        + "."
        + extension
    )

    s3.put_object(
        Bucket=FOOD_IMAGES_BUCKET,
        Key=image_key,
        Body=image_bytes,
        ContentType=media_type,
        ServerSideEncryption="AES256"
    )

    return image_key


# ==========================================
# MAIN LAMBDA HANDLER
# ==========================================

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

        action = str(body.get("action", "")).strip()

        # ==================================
        # REGISTER
        # ==================================

        if action == "register":

            phone = normalize_phone(
                body.get("patient_phone")
            )

            pin = str(body.get("pin", "")).strip()
            chat_id = str(
                body.get("caregiver_chat_id", "")
            ).strip()

            patient_name = str(
                body.get("patient_name", "")
            ).strip()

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
                        "status_msg": (
                            "هذا الرقم مسجل بالفعل. "
                            "سجل الدخول بدلًا من إنشاء حساب جديد."
                        )
                    })
                raise

            token = make_token(patient_id, phone)

            return response(200, {
                "success": True,
                "status_msg": "تم إنشاء الحساب بنجاح.",
                "token": token,
                "patient_name": patient_name
            })

        # ==================================
        # LOGIN
        # ==================================

        if action == "login":

            phone = normalize_phone(
                body.get("patient_phone")
            )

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
                    "status_msg": (
                        "رقم الهاتف أو كود الدخول غير صحيح."
                    )
                })

            calculated = hash_pin(
                pin,
                profile["pin_salt"]
            )

            if not hmac.compare_digest(
                calculated,
                profile["pin_hash"]
            ):
                return response(401, {
                    "success": False,
                    "status_msg": (
                        "رقم الهاتف أو كود الدخول غير صحيح."
                    )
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

        # ==================================
        # AUTHENTICATION FOR OTHER ACTIONS
        # ==================================

        profile = get_authenticated_patient(event)

        if not profile:
            return response(401, {
                "success": False,
                "status_msg": (
                    "انتهت جلسة الدخول أو لم يتم تسجيل الدخول. "
                    "سجل الدخول مرة أخرى."
                )
            })

        patient_id = profile["patient_id"]
        chat_id = profile.get("caregiver_chat_id")

        # ==================================
        # SAVE GLUCOSE READING
        # ==================================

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

            meal_time = str(
                body.get("meal_time", "")
            ).strip()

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
                + "المريض: "
                + profile.get("patient_name", "مريض")
                + "\n"
                + "القراءة: "
                + str(level)
                + " mg/dL\n"
                + "التوقيت: "
                + (meal_time or "غير محدد")
                + "\n\n"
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

        # ==================================
        # HISTORY
        # ==================================

        if action == "history":

            items = get_history(patient_id)

            summary = calculate_90_day_summary(items)

            return response(200, {
                "success": True,
                "status_msg": "تم تحميل السجل.",
                "history": items,
                "summary": summary
            })

        # ==================================
        # SAVE HbA1c
        # ==================================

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

        # ==================================
        # SAVE MEAL + ANALYZE IMAGE
        # ==================================

        if action == "save_meal":

            image_base64 = body.get("image_base64")
            media_type = str(
                body.get("media_type", "image/jpeg")
            ).strip()

            if not image_base64:
                return response(400, {
                    "success": False,
                    "status_msg": "لم تصل صورة الوجبة. حاول اختيار الصورة مرة أخرى."
                })

            # Analyze the image.
            analysis, image_bytes = analyze_food_image(
                image_base64,
                media_type
            )

            # Save the original image privately in S3.
            image_key = store_food_image(
                image_bytes,
                patient_id,
                media_type
            )

            carbs = analysis["estimated_carbs_g"]

            # Save the analysis in DynamoDB.
            item = save_record(
                patient_id,
                "MEAL",
                {
                    "description": analysis["description"],
                    "food_name": analysis["food_name"],
                    "estimated_carbs_g": (
                        Decimal(str(carbs))
                        if carbs is not None
                        else None
                    ),
                    "uncertainty_note": analysis["uncertainty_note"],
                    "image_attached": True,
                    "image_key": image_key
                }
            )

            carbs_text = (
                str(round(carbs, 1)) + " جرام تقريبًا"
                if carbs is not None
                else "تعذر تقديره من الصورة"
            )

            message = (
                "🍽️ حتة سكر - تحليل وجبة جديدة\n\n"
                + "المريض: "
                + profile.get("patient_name", "مريض")
                + "\n"
                + "الوجبة: "
                + analysis["food_name"]
                + "\n"
                + "الوصف: "
                + analysis["description"]
                + "\n"
                + "الكربوهيدرات التقديرية: "
                + carbs_text
                + "\n\n"
                + "ملاحظة: "
                + analysis["uncertainty_note"]
                + "\n\n"
                + "هذا تقدير آلي تقريبي من الصورة، "
                + "ولا يُستخدم لحساب جرعة الأنسولين."
            )

            telegram_sent = send_telegram_message(
                chat_id,
                message
            )

            return response(200, {
                "success": True,
                "status_msg": (
                    "تم تحليل صورة الوجبة وحفظ النتيجة. "
                    "الكربوهيدرات تقديرية وليست قياسًا دقيقًا."
                ),
                "telegram_sent": telegram_sent,
                "analysis": analysis,
                "record": item
            })

        # ==================================
        # PROFILE
        # ==================================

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
            "status_msg": (
                "حصل خطأ داخلي. راجع CloudWatch Logs."
            )
        })
