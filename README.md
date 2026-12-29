# SecuCode Pro 3.0

منصة عربية لفحص الروابط وحماية التصفح من التصيّد والمواقع المزيفة.

**المطورون:** طارق مصطفى (Tarek Mostafa) · مازن عمرو (Mazen Amro)

## المكونات
| الجزء | الوظيفة |
|---|---|
| `utils/heuristics.py` + `rules.json` | محرك محلي: انتحال العلامات، تقليد الحروف، مؤشرات التصيّد (يعمل بلا مفاتيح) |
| `utils/analyzer.py` | دمج المصادر بمهلة 8.5 ثانية وذاكرة مؤقتة، مع درجة ثقة وأسباب |
| `utils/security.py` | حماية SSRF وإعادة ربط DNS، وتحديد معدل الطلبات |
| `extension/` | إضافة Chrome/Edge للحماية التلقائية |

## التشغيل
```bash
pip install -r requirements.txt
cp .env.example .env
python app.py
python -m unittest discover tests
```

## متغيرات البيئة (Vercel)
`ADMIN_TOKEN` (طويل وعشوائي) · `VT_API_KEY` · `GSB_API_KEY` · `ABUSEIPDB_KEY` · `URLHAUS_AUTH_KEY` · `DATABASE_URL` أو `SUPABASE_DB_PASSWORD` · `TELEGRAM_TOKEN`/`TELEGRAM_CHAT_ID`

بعد تعديل `extension/` أو `utils/rules.json`: `python tools/build_extension.py`

## حدود معروفة
- لا توجد أداة تكشف كل المواقع الضارة؛ «لا تهديدات معروفة» ليست ضماناً.
- تحديد معدل الطلبات لكل نسخة خادم (serverless) وليس عاماً.

MIT · © 2026 طارق مصطفى و مازن عمرو
