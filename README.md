# 🛡️ AI-NSMS — نظام مراقبة وأمن الشبكات الذكي (IDS + IPS)

<div align="center">

**Intelligent Network Security Monitoring & Active Prevention System**  
منصة مركز العمليات الأمنية (SOC) المدعومة بالذكاء الاصطناعي

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-Web%20Framework-black?style=for-the-badge&logo=flask)](https://flask.palletsprojects.com)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-ML-orange?style=for-the-badge&logo=scikit-learn)](https://scikit-learn.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](IDS-Mon-AI-main/LICENSE)

</div>

---

## 🌟 نبذة عن المشروع

**AI-NSMS** هو نظام أمني سيبراني متكامل من الجيل التالي يجمع بين:

- 🔍 **نظام كشف التسلل (IDS)** — رصد وتحليل حركة الشبكة بالذكاء الاصطناعي
- 🛡️ **نظام منع التسلل (IPS)** — صد وحظر الهجمات تلقائياً وفورياً
- 📊 **مركز عمليات أمنية (SOC)** — لوحة تحكم ويب مباشرة لمراقبة كل شيء
- 🔬 **تحقيق جنائي رقمي** — تحليل الهجمات وبناء خطوط زمنية مفصلة

> **مبدأ النظام:** _"ماف مخلوق يخش بدون ما يكون عندي علم"_ — أي جهاز أو اتصال يدخل الشبكة يتم رصده وتحليله وتسجيله فوراً.

---

## 🎯 التهديدات التي يكشفها ويصدها النظام

| التهديد | الخطورة | درجة التهديد | الصد التلقائي |
|---|:---:|:---:|:---:|
| هجمات حجب الخدمة (DDoS/DoS) | 🔴 CRITICAL | 95/100 | ✅ حظر فوري |
| هجمات تطبيقات الويب (SQLi, XSS) | 🔴 CRITICAL | 90/100 | ✅ حظر فوري |
| البرمجيات الخبيثة والتروجانات | 🔴 CRITICAL | 90/100 | ✅ حظر الاتصال |
| كسر التوثيق (Brute Force) | 🟠 HIGH | 85/100 | ✅ حظر مؤقت |
| تسريب البيانات (Data Exfiltration) | 🟠 HIGH | 85/100 | ✅ عزل التدفق |
| التحرك الجانبي (Lateral Movement) | 🟠 HIGH | 80/100 | ✅ حظر داخلي |
| الاتصال بخوادم التحكم (C2) | 🟠 HIGH | 75/100 | ✅ حظر الخادم |
| فحص المنافذ (Port Scanning) | 🟠 HIGH | 70/100 | ✅ حظر المصدر |
| وصول غير مصرح به | 🟠 HIGH | 70/100 | ✅ إغلاق القناة |
| شذوذات مجهولة (Unknown Anomaly) | 🟡 MEDIUM | 50/100 | ⚠️ تنبيه ومراقبة |
| أجهزة جديدة (Zero-Trust) | 🟡 MEDIUM | 35-60 | ⚠️ إنذار وتسجيل |

---

## 🏗️ هيكل المشروع

```
IPD/
├── IDS-Mon-AI-main/          # المشروع الرئيسي
│   ├── src/
│   │   ├── engine/           # محركات الذكاء الاصطناعي والمعالجة
│   │   │   ├── active_defense.py      # محرك الصد والدفاع النشط (IPS)
│   │   │   ├── asset_tracker.py       # اكتشاف الأجهزة (Zero-Trust)
│   │   │   ├── endpoint_monitor.py    # مراقبة أمن السيرفر
│   │   │   ├── threat_detector.py     # الفحص العميق للحزم (DPI)
│   │   │   ├── forensics_engine.py    # محرك التحقيق الجنائي
│   │   │   ├── live_capture.py        # التقاط الحزم المباشر
│   │   │   ├── flow_collector.py      # جمع تدفقات الشبكة
│   │   │   ├── feature_adapter.py     # استخراج الخصائص
│   │   │   └── pipeline.py            # محرك القرار متعدد الطبقات
│   │   ├── database/         # قاعدة البيانات
│   │   │   ├── connection.py          # الاتصال بـ PostgreSQL/SQLite
│   │   │   ├── models.py              # نماذج البيانات
│   │   │   └── seed.py                # البيانات الأولية
│   │   ├── auth/             # المصادقة والصلاحيات (RBAC)
│   │   ├── routes/           # مسارات Flask API
│   │   ├── preprocessing.py           # معالجة البيانات (StandardScaler)
│   │   ├── anomaly_model.py           # Isolation Forest
│   │   ├── classifier_model.py        # Random Forest
│   │   ├── realtime_monitor.py        # واجهة CLI للمراقبة
│   │   └── dashboard.py               # نقطة تشغيل Flask SOC
│   ├── templates/            # واجهات الويب (Jinja2 / HTML)
│   ├── static/               # CSS + JavaScript + Web Audio API
│   ├── data/                 # بيانات UNSW-NB15 للتدريب
│   ├── models/               # نماذج AI المحفوظة (.joblib)
│   ├── run.sh                # سكريبت التشغيل الرئيسي
│   ├── schema.sql            # مخطط قاعدة البيانات
│   ├── requirements.txt      # متطلبات Python
│   └── README.md             # توثيق المشروع (إنجليزي)
├── AI-NSMS_Defense_Formatted.ppt   # عرض تقديمي للمشروع
├── AI_NSMS2.doc / .docx           # وثيقة المشروع التفصيلية
└── README.md                       # هذا الملف
```

---

## 🔬 المعمارية الذكية متعددة الطبقات

```
[ حركة مرور الشبكة الحية ]
         ↓
[ محرك الصد السريع ] ──► IP محظور؟ ──► إسقاط فوري (DROP)
         ↓
[ Zero-Trust Tracker ] ──► جهاز جديد؟ ──► إنذار + تسجيل
         ↓
[ Deep Packet Inspection ] ──► كشف SQLi, XSS, Trojans, C2
         ↓
[ استخراج 11 خاصية من تدفق الشبكة ]
         ↓
  ┌──────────────┐    ┌────────────────────┐
  │ Random Forest │    │  Isolation Forest  │
  │ (Multi-Class) │    │  (Anomaly Detect)  │
  └──────┬───────┘    └─────────┬──────────┘
         └──────────┬───────────┘
                    ↓
   [ محرك القرار والتحكيم (0-100 Threat Score) ]
         ↓                    ↓
[ كشف وتنبيه SOC ]    [ صد ودفاع نشط IPS ]
```

**الخصائص الـ 11 المستخرجة من كل تدفق شبكي:**
`Protocol` · `Dest Port` · `Total Bytes` · `Avg Packet Size` · `Std Dev Packet Size` · `Packet Count` · `Flow Duration` · `Avg IAT` · `Max IAT` · `PPS` · `BPS`

---

## 🚀 طريقة التشغيل السريع

### 1. التثبيت
```bash
git clone https://github.com/Mustafa-Mohammed-Security/IDS-Mon-AI.git
cd IDS-Mon-AI
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. تدريب نماذج الذكاء الاصطناعي
```bash
python src/train_model.py
# دقة 97.4% على 113,894 عينة من UNSW-NB15
```

### 3. تشغيل لوحة التحكم SOC
```bash
python src/dashboard.py
# افتح المتصفح على: http://localhost:5000
```

### 4. تشغيل المراقبة المباشرة (الطريقة المُوصى بها)
```bash
sudo ./run.sh
```

### أوامر إضافية عبر `run.sh`
```bash
./run.sh defense              # عرض حالة الصد والعناوين المحظورة
./run.sh block 192.168.1.5    # حظر IP يدوياً
./run.sh unblock 192.168.1.5  # فك الحظر
./run.sh hosts                # الأجهزة المكتشفة على الشبكة
./run.sh scan                 # فحص أمني فوري للسيرفر
./run.sh web                  # تشغيل لوحة التحكم فقط
```

---

## 🗄️ قاعدة البيانات

يدعم النظام **PostgreSQL** و**SQLite** (تلقائياً بدون إعداد):

| الجدول | المحتوى |
|---|---|
| `users` | المستخدمون والصلاحيات (RBAC) |
| `network_flows` | سجل 100% من تدفقات الشبكة |
| `detections` | نتائج الذكاء الاصطناعي والتصنيفات |
| `alerts` | التنبيهات الأمنية القابلة للتصرف |
| `blocked_ips` | قائمة العناوين المحظورة |
| `known_hosts` | سجل الأجهزة المكتشفة |
| `system_logs` | سجل التدقيق غير القابل للتعديل |

**للاتصال بـ PostgreSQL (اختياري):**
```bash
createdb ids_database
psql -d ids_database -f schema.sql
export DATABASE_URL="postgresql://postgres:password@localhost:5432/ids_database"
```

---

## 👥 بيانات الدخول الافتراضية

| المستخدم | كلمة المرور | الدور | الصلاحيات |
|---|---|:---:|---|
| `admin` | `Admin@12345` | ADMIN | صلاحيات كاملة شاملة الصد والدفاع النشط |
| `analyst` | `Analyst@12345` | SECURITY_ANALYST | مراقبة، تنبيهات، تقارير جنائية |

---

## 📱 صفحات النظام

| الصفحة | المسار | الوصف |
|---|---|---|
| لوحة التحكم الرئيسية | `/` | إحصاءات وتلخيص أمني لحظي |
| الصد النشط (IPS) | `/defense` | إدارة الحظر وقائمة المحظورين |
| الأجهزة المكتشفة | `/hosts` | Zero-Trust Device Tracker |
| أمن نقطة النهاية | `/endpoint` | مراقبة السيرفر والعمليات |
| التحقيق الجنائي | `/forensics` | خط زمني للهجمات + MITRE ATT&CK |
| التنبيهات | `/alerts` | قائمة التنبيهات الأمنية الحية |
| مراقبة الشبكة | `/monitoring` | تدفقات الشبكة المباشرة |

---

## 🧪 بيئة الاختبار المعتمدة

```
[ شبكة محلية محكومة ]
        │
   ┌────┴────┐──────────────────┐
   ▼         ▼                  ▼
[ Machine A      [ Machine B          [ Machine C
  AI-NSMS ]        Normal Traffic ]     Kali Linux ]
  Parrot/Linux      Windows/Linux        Security Tester
  10.251.32.71      10.251.32.80         192.168.1.200
```

**اختبارات موثقة:**
```bash
# Port Scan → 70/100 HIGH
nmap -sS -p 20-1000 10.251.32.71

# Brute Force → 85/100 HIGH
hydra -l admin -P wordlist.txt ssh://10.251.32.71

# DDoS → 95/100 CRITICAL
hping3 -S --flood -p 80 10.251.32.71
```

---

## 📦 المتطلبات التقنية

```
Python 3.8+
scapy · pandas · numpy · scikit-learn
flask · joblib · matplotlib
python-dotenv · SQLAlchemy · psycopg2-binary
```

---

## 📄 الترخيص

هذا المشروع مرخص تحت [رخصة MIT](IDS-Mon-AI-main/LICENSE).

---

<div align="center">

**AI-NSMS** · Mustafa Mohammed Security · 249Shadow Community

</div>
