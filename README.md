# 🩸 حتة سكر (Hattet Sokar) — Serverless Diabetes Tracker

تطبيق ويب سحابي لمتابعة قراءات السكر اليومية، السكر التراكمي (HbA1c)، وتوثيق الوجبات، مع إرسال تنبيهات طوارئ فورية وتوصيات طبية عبر Telegram.

## 🏗️ المعمارية السحابية (Cloud Architecture)
- **Frontend:** HTML5, CSS3 (Responsive UI & Dark/Light Mode), Vanilla JavaScript مستضاف على **Amazon S3 (Static Website Hosting)**.
- **Backend:** كود **Python** يعمل بدون خوادم على **AWS Lambda** ومكشوف عبر **Lambda Function URL** مع تفعيل CORS.
- **Notifications:** تكامل لحظي مع **Telegram Bot API** لإرسال تنبيهات الهبوط والارتفاع الحاد للمرافقين.

## ⚙️ خطوات التشغيل (Setup)
1. رفع `lambda_function.py` على **AWS Lambda** وتفعيل Function URL مع ضبط CORS (`Allow-Origin: *`).
2. إضافة متغير البيئة `TELEGRAM_BOT_TOKEN` في إعدادات Lambda Configuration.
3. وضع رابط الـ Function URL داخل `index.html` في متغير `API_URL` ورفعه على **Amazon S3**.