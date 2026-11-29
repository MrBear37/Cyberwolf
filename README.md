🐺 Cyberwolf

Cyberwolf, Python ile geliştirilmiş modüler bir alan adı ve web güvenliği analiz aracıdır. Web yapılandırması, DNS kayıtları, IP istihbaratı, SSL/TLS sertifikaları ve e-posta alan adı güvenliği hakkında teknik veriler toplar.

Birleşik analiz özelliği, farklı modüllerden gelen sonuçları bir araya getirerek güvenlik bulguları ve sezgisel bir risk değerlendirmesi oluşturur.

Cyberwolf bir istismar aracı değildir ve profesyonel penetrasyon testinin yerini almaz. Otomatik analiz sonuçları mutlaka insan tarafından doğrulanmalıdır.

GitHub: https://github.com/MrBear37/Cyberwolf

---

İçindekiler

- "Özellikler" (#özellikler)
- "Modüller" (#modüller)
- "Gereksinimler" (#gereksinimler)
- "Kurulum" (#kurulum)
- "Kullanım" (#kullanım)
- "Web Paneli" (#web-paneli)
- "Raporlama Sistemi" (#raporlama-sistemi)
- "Risk Analizi" (#risk-analizi)
- "Gizlilik ve Güvenlik" (#gizlilik-ve-güvenlik)
- "Sorun Giderme" (#sorun-giderme)
- "Proje Yapısı" (#proje-yapısı)
- "English Documentation" (#english)

Özellikler

- HTTP/HTTPS web yapılandırması analizi
- HTTP güvenlik başlıklarının kontrolü
- DNS kayıtlarının incelenmesi
- IP adresi istihbaratı
- SSL/TLS sertifika ve bağlantı analizi
- SPF, DMARC ve MX e-posta güvenliği kontrolleri
- Birleşik güvenlik analizi
- Otomatik güvenlik bulgusu üretimi
- Sezgisel risk puanlama sistemi
- JSON raporları
- HTML güvenlik raporları
- Tarama geçmişi
- Önceki analizlerle risk karşılaştırması
- Yerel web kontrol paneli

Modüller

Modül| Açıklama
Web Scanner| HTTP/HTTPS yanıtlarını ve seçili güvenlik başlıklarını inceler.
DNS Intelligence| A, AAAA, MX, NS ve TXT DNS kayıtlarını sorgular.
IP Intelligence| IP adresinin konum, ISP, ASN ve çeşitli ağ göstergelerini inceler.
SSL/TLS Intelligence| TLS bağlantısını, sertifikayı, geçerlilik tarihlerini ve kullanılan protokolü kontrol eder.
Email Security Intelligence| SPF, DMARC ve MX kayıtlarını analiz eder.
Unified Analysis| Diğer modülleri bir araya getirerek birleşik güvenlik analizi oluşturur.
Finding Engine| Analiz sonuçlarından güvenlik bulguları üretir ve önem derecelerini belirler.
Risk Engine| Bulguların ağırlığına göre sezgisel risk puanı hesaplar.
Report Engine| Analiz sonuçlarını raporlar.
HTML Report| Birleşik analiz sonuçlarını görsel HTML raporuna dönüştürür.
Risk Comparison| Aynı alan adına ait iki analizin bulgularını karşılaştırır.

Teknik kapsam

Web Scanner

Aşağıdaki HTTP güvenlik başlıklarının varlığını kontrol eder:

- Strict-Transport-Security
- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy

Bir başlığın eksik olması tek başına istismar edilebilir bir güvenlik açığı olduğunu göstermez.

DNS Intelligence

DNS sorgularında Cloudflare DNS-over-HTTPS servisini kullanır.

IP Intelligence

IP istihbaratı için ipwho.is servisine başvurur. Sonuçların kapsamı ve doğruluğu üçüncü taraf sağlayıcıya bağlıdır.

SSL/TLS Intelligence

Hedefin 443/TCP portunda TLS bağlantısını inceler.

Email Security Intelligence

SPF, DMARC ve MX kayıtlarını kontrol eder. DNS yanıtındaki AD göstergesi tek başına DNSSEC yapılandırmasının kesin kanıtı değildir.

Gereksinimler

- Python 3
- Git
- İnternet bağlantısı
- requirements.txt içerisinde belirtilen Python bağımlılıkları

Proje Android üzerinde Termux kullanılarak geliştirilmiş ve test edilmiştir. Diğer işletim sistemlerinde ortamlarına göre uyarlama gerekebilir.

Kurulum

Android / Termux

pkg update && pkg upgrade -y
pkg install python git -y

git clone https://github.com/MrBear37/Cyberwolf.git

cd Cyberwolf

python -m venv .venv

source .venv/bin/activate

pip install -r requirements.txt

Linux / macOS

git clone https://github.com/MrBear37/Cyberwolf.git

cd Cyberwolf

python3 -m venv .venv

source .venv/bin/activate

python -m pip install -r requirements.txt

Windows PowerShell

git clone https://github.com/MrBear37/Cyberwolf.git

cd Cyberwolf

py -m venv .venv

.venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt

Kullanım

Sanal ortam etkinleştirildikten sonra proje klasöründe şu komutu çalıştırın:

python -m cyberwolf.main

Cyberwolf etkileşimli terminal menüsünü açar:

1. Web Scanner
2. DNS Intelligence
3. IP Intelligence
4. SSL/TLS Intelligence
5. Email Security Intelligence
6. Unified Analysis
7. Generate HTML Report
0. Exit

İstediğiniz modülü seçin ve ekrandaki yönergeleri takip edin.

Modül kullanım örnekleri

Aşağıdaki değerler yalnızca girdi biçimini göstermek için verilmiştir. Gerçek analizleri sadece size ait veya açıkça test izniniz bulunan sistemlerde gerçekleştirin.

Modül| Beklenen girdi| Örnek
Web Scanner| Tam URL| https://example.com
DNS Intelligence| Alan adı| example.com
IP Intelligence| IP adresi| 8.8.8.8
SSL/TLS Intelligence| Alan adı| example.com
Email Security Intelligence| Alan adı| example.com
Unified Analysis| Yalnızca alan adı| example.com

Unified Analysis

Birleşik analiz için menüden "6" seçeneğini kullanın.

Cyberwolf:

1. Girilen alan adını doğrular.
2. DNS çözümlemesi gerçekleştirir.
3. Web Scanner modülünü çalıştırmayı dener.
4. DNS kayıtlarını inceler.
5. Alan adının çözümlenen IPv4 adresini analiz eder.
6. SSL/TLS bağlantısını inceler.
7. E-posta güvenliği kayıtlarını kontrol eder.
8. Bulguları bir araya getirir.
9. Risk değerlendirmesi oluşturur.
10. Birleşik JSON raporunu kaydeder.

Önemli: Birleşik analiz hedef doğrulaması yalnızca geçerli alan adı kabul eder. URL, port, yol veya doğrudan IP adresi girmeyin. Alan adının genel IP adreslerine çözülmesi gerekir.

Bir modülün tamamlanamaması tüm analizin mutlaka başarısız olduğu anlamına gelmez. Rapor içerisindeki modül durumlarını inceleyin.

Web Paneli

Cyberwolf yerel bir web kontrol paneli de sunar.

Başlatmak için:

python -m cyberwolf.web_dashboard

Tarayıcıdan şu adresi açın:

http://127.0.0.1:8765

Panel üzerinden:

- Birleşik analiz başlatabilirsiniz.
- Son analiz sonuçlarını görüntüleyebilirsiniz.
- Tarama geçmişini inceleyebilirsiniz.
- Aynı alan adına ait analizleri karşılaştırabilirsiniz.
- Son HTML raporunu açabilirsiniz.

Paneli durdurmak için terminalde "CTRL+C" kullanın.

Güvenlik uyarısı: Panel varsayılan olarak yalnızca "127.0.0.1" adresinde çalışır ve yerel kullanım için tasarlanmıştır. Güvenlik kontrolleri eklenmeden herkese açık ağlara açılmamalıdır.

Raporlama Sistemi

Cyberwolf raporları proje içerisindeki "reports/" klasörüne kaydeder.

Dosya| İçerik
report_*.json| Web Scanner raporu
dns_*.json| DNS analiz sonuçları
ip_*.json| IP istihbaratı
tls_*.json| SSL/TLS analiz sonuçları
email_security_*.json| E-posta güvenliği sonuçları
unified_*.json| Birleşik güvenlik analizi
cyberwolf_report.html| HTML güvenlik raporu

HTML raporu oluşturmak için ana menüde "7" seçeneğini kullanın. Önceden oluşturulmuş bir birleşik JSON raporu bulunmalıdır.

Raporları paylaşmadan önce hedef alan adı, IP adresi ve altyapı bilgileri gibi hassas olabilecek verileri kontrol edin.

Risk Analizi

Cyberwolf, birleşik analizde güvenlik bulgularını önem derecelerine göre ağırlıklandırır.

Risk seviyeleri:

Seviye| Puan
INFO| 0
LOW| 1–24
MEDIUM| 25–49
HIGH| 50–74
CRITICAL| 75–100

Bu puan sezgisel bir göstergedir. Doğrulanmış bir güvenlik standardı, istismar olasılığı veya profesyonel penetrasyon testi sonucu değildir.

Not: Bağımsız Web Scanner raporunun puanlama yöntemi birleşik analizde kullanılan bulgu ağırlıklandırmasından farklıdır. Farklı rapor türlerindeki puanlar doğrudan karşılaştırılmamalıdır.

Gizlilik ve Güvenlik

Cyberwolf analiz sırasında hedef sistemlere ve bazı üçüncü taraf servislere istek gönderir.

Kullanılan dış servisler:

- "cloudflare-dns.com" — DNS sorguları
- "ipwho.is" — IP istihbaratı
- Analiz edilen hedef — Web ve TLS bağlantıları

Sorgulanan alan adı veya IP adresi ilgili servis sağlayıcılar tarafından görülebilir. Üçüncü taraf servislerin gizlilik koşullarını inceleyin.

Yetkili kullanım

- Yalnızca sahibi olduğunuz sistemleri analiz edin veya açık test izni alın.
- Kurumsal sistemlerde yazılı test kapsamı belirleyin.
- Otomatik bulguları manuel olarak doğrulayın.
- İzinsiz erişim veya hizmet kesintisi amacıyla kullanmayın.
- İlgili mevzuata ve üçüncü taraf servislerin koşullarına uyun.

Cyberwolf olduğu gibi sunulur. Hatasız sonuç veya belirli bir amaca uygunluk garantisi verilmez.

Sorun Giderme

ModuleNotFoundError: No module named 'rich'

Sanal ortamı etkinleştirip bağımlılıkları yükleyin:

source .venv/bin/activate

python -m pip install -r requirements.txt

DNS veya IP sorgusu başarısız

İnternet bağlantınızı ve üçüncü taraf servislerin erişilebilirliğini kontrol edin.

Birleşik analiz hedefi reddediliyor

Yalnızca alan adı girin:

example.com

URL, port, yol veya IP adresi kullanmayın.

Web paneli açılmıyor

Panelin çalıştığını ve "8765" portunun başka bir uygulama tarafından kullanılmadığını kontrol edin.

Proje Yapısı

Cyberwolf/
│
├── cyberwolf/
│   │
│   ├── core/
│   │   ├── report_engine.py
│   │   ├── unified_analysis.py
│   │   ├── finding_engine.py
│   │   ├── html_report.py
│   │   ├── risk_comparison.py
│   │   └── target_validator.py
│   │
│   ├── modules/
│   │   ├── web_scanner.py
│   │   ├── dns_intelligence.py
│   │   ├── ip_intelligence.py
│   │   ├── ssl_tls_intelligence.py
│   │   └── email_security_intelligence.py
│   │
│   ├── utils/
│   │
│   ├── main.py
│   └── web_dashboard.py
│
├── tests/
├── reports/
├── requirements.txt
└── README.md

---

English

Overview

Cyberwolf is a modular Python-based domain and web security analysis tool. It collects technical information about web configurations, DNS records, IP intelligence, SSL/TLS certificates, and email-domain security.

Unified Analysis combines module results into security findings and a heuristic risk assessment.

Cyberwolf is not an exploitation framework and does not replace a professional penetration test. Automated findings require human validation.

Features

- HTTP/HTTPS response analysis
- HTTP security-header checks
- DNS record inspection
- IP intelligence
- SSL/TLS certificate analysis
- SPF, DMARC, and MX checks
- Unified security analysis
- Automated security findings
- Heuristic risk scoring
- JSON and HTML reports
- Scan history
- Risk comparison
- Local web dashboard

Modules

Module| Description
Web Scanner| Checks HTTP/HTTPS responses and selected security headers.
DNS Intelligence| Queries A, AAAA, MX, NS, and TXT records.
IP Intelligence| Retrieves IP geolocation, ISP, ASN, and network indicators.
SSL/TLS Intelligence| Examines TLS connections, certificates, validity dates, protocol, and cipher information.
Email Security Intelligence| Checks SPF, DMARC, and MX records.
Unified Analysis| Combines the analysis modules into a unified assessment.
Finding Engine| Generates security findings and severity levels.
Risk Engine| Calculates a heuristic risk score.
Report Engine| Saves analysis results.
HTML Report| Generates a visual HTML report.
Risk Comparison| Compares findings from two reports for the same domain.

Requirements

- Python 3
- Git
- Internet connection
- Dependencies listed in "requirements.txt"

The project was developed and tested on Android using Termux. Other operating systems may require environment-specific adjustments.

Installation

Android / Termux

pkg update && pkg upgrade -y
pkg install python git -y

git clone https://github.com/MrBear37/Cyberwolf.git

cd Cyberwolf

python -m venv .venv

source .venv/bin/activate

pip install -r requirements.txt

Linux / macOS

git clone https://github.com/MrBear37/Cyberwolf.git

cd Cyberwolf

python3 -m venv .venv

source .venv/bin/activate

python -m pip install -r requirements.txt

Windows PowerShell

git clone https://github.com/MrBear37/Cyberwolf.git

cd Cyberwolf

py -m venv .venv

.venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt

Usage

Activate the virtual environment and run:

python -m cyberwolf.main

The interactive menu provides:

1. Web Scanner
2. DNS Intelligence
3. IP Intelligence
4. SSL/TLS Intelligence
5. Email Security Intelligence
6. Unified Analysis
7. Generate HTML Report
0. Exit

Select a module and follow the prompts.

Input examples

Use only systems you own or have explicit permission to test.

Module| Input| Example
Web Scanner| Full URL| https://example.com
DNS Intelligence| Domain| example.com
IP Intelligence| IP address| 8.8.8.8
SSL/TLS Intelligence| Domain| example.com
Email Security Intelligence| Domain| example.com
Unified Analysis| Domain only| example.com

Unified Analysis

Select option "6" to run a unified analysis.

Cyberwolf validates the domain, attempts to execute the web, DNS, IP, TLS, and email-security modules, generates findings, calculates a heuristic risk summary, and saves a unified JSON report.

Unified Analysis accepts domain names only. URLs, ports, paths, direct IP targets, localhost, and domains resolving to non-public IP addresses are rejected.

A module may fail or return no data while other modules complete. Check the module statuses in the report.

Web Dashboard

Start the local dashboard:

python -m cyberwolf.web_dashboard

Open:

http://127.0.0.1:8765

The dashboard provides:

- Unified analysis
- Latest analysis overview
- Scan history
- Risk comparison
- Latest HTML report access

Press "CTRL+C" in the terminal to stop the dashboard.

Security note: The dashboard binds to "127.0.0.1" by default and is intended for local use. Do not expose it to untrusted networks.

Reports

Reports are saved in the "reports/" directory.

File| Description
report_*.json| Web Scanner report
dns_*.json| DNS analysis
ip_*.json| IP intelligence
tls_*.json| TLS analysis
email_security_*.json| Email security analysis
unified_*.json| Unified security analysis
cyberwolf_report.html| HTML security report

Select menu option "7" to generate an HTML report. A unified JSON report must already exist.

Review reports before sharing because they may contain target and infrastructure information.

Risk Analysis

Unified Analysis calculates a heuristic risk score based on the severity weights of generated findings.

Level| Score
INFO| 0
LOW| 1–24
MEDIUM| 25–49
HIGH| 50–74
CRITICAL| 75–100

This score is not a validated security standard, probability estimate, or penetration-test result.

The standalone Web Scanner uses a different scoring method. Scores from different report types should not be compared directly.

Privacy and Security

Cyberwolf sends requests to the target and external services:

- "cloudflare-dns.com" — DNS queries
- "ipwho.is" — IP intelligence
- The specified target — Web and TLS connections

The queried domain or IP may be visible to these service providers. Review their privacy policies before use.

Authorized Use

- Only analyze systems you own or have explicit permission to test.
- Obtain written authorization and scope for organizational environments.
- Validate automated findings manually.
- Do not use Cyberwolf for unauthorized access or disruption.
- Follow applicable laws and third-party service terms.

Cyberwolf is provided as is, without guarantees of accuracy or fitness for a particular purpose.

Project Structure

Cyberwolf/
├── cyberwolf/
│   ├── core/
│   ├── modules/
│   ├── utils/
│   ├── main.py
│   └── web_dashboard.py
├── tests/
├── reports/
├── requirements.txt
└── README.md

---

Disclaimer

Cyberwolf is an educational and defensive security analysis project. It does not guarantee detection of every security issue. All findings require context and human review.

Use this software only within an authorized testing scope.
