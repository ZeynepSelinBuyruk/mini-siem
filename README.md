# Mini SIEM

Logları okuyan, şüpheli davranışları kurallarla yakalayan ve uyarıları web panelinde gösteren küçük bir tehdit tespit aracı.

*A small, educational SIEM in Python: it parses SSH, web and firewall logs, applies detection rules and shows alerts in the terminal, as JSON or in a web dashboard.*

![Mini SIEM demosu: önce terminal raporu, sonra web paneli](docs/demo.gif)

## Neden?

SIEM (Security Information and Event Management), farklı sistemlerin loglarını tek yerde toplayıp saldırı belirtisi arayan yazılımdır. Splunk ve Wazuh gibi araçlar bunu büyük ölçekte yapar. Bu proje aynı fikrin çekirdeğini okunabilir boyutta kurar: **log → olay → kural → uyarı**.

## Demo

Depoda hazır örnek loglar var, denemek için kendi loguna ihtiyacın yok. [Kurulumdan](#kurulum) sonra:

```bash
python -m mini_siem --demo
```

Çıktı:

```text
529 olay incelendi, 10 uyarı, 4 şüpheli IP

KRİTİK  2026-12-20 14:05:00  198.51.100.23    Şifre denemelerinden sonra 'deploy' hesabına giriş yapıldı
YÜKSEK  2026-12-20 03:12:00  203.0.113.45     40 başarısız SSH girişi, 8 farklı kullanıcı adı
YÜKSEK  2026-12-20 09:41:00  198.51.100.77    2 istekte SQL injection kalıbı
YÜKSEK  2026-12-20 09:41:20  198.51.100.77    1 istekte Path traversal kalıbı
YÜKSEK  2026-12-20 09:41:30  198.51.100.77    1 istekte XSS kalıbı
YÜKSEK  2026-12-20 14:05:00  198.51.100.23    12 başarısız SSH girişi, 1 farklı kullanıcı adı
ORTA    2026-12-20 02:58:00  203.0.113.45     26 farklı port denendi
ORTA    2026-12-20 16:40:00  203.0.113.99     150 yoğun web isteği
DÜŞÜK   2026-12-20 09:30:00  198.51.100.77    20 farklı sayfa arandı (404)
DÜŞÜK   2026-12-20 09:30:00  198.51.100.77    24 istekte tarama aracı: gobuster, sqlmap
```

Bu çıktıda bir saldırı hikâyesi okunabiliyor: `198.51.100.23`, `deploy` hesabına 12 kez yanlış şifre denemiş ve sonunda girmiş. İlk bakılması gereken uyarı bu olduğu için en üstte.

Aynı uyarıları panelde görmek için komuta `--serve` ekle ve <http://127.0.0.1:5000> adresini aç:

```bash
python -m mini_siem --demo --serve
```

![Web paneli](docs/panel.png)

Üstteki kutular önem derecesine göre, bir IP'ye tıklamak o IP'ye göre süzer; ikisi birlikte de kullanılabilir.

Uyarılar JSON olarak da alınabilir: `--json report.json` ile dosyaya, panel açıkken `/api/alerts` adresinden.

```json
{
  "rule": "ssh_login_after_brute_force",
  "severity": "critical",
  "ip": "198.51.100.23",
  "first_seen": "2026-12-20T14:05:00+00:00",
  "last_seen": "2026-12-20T14:06:10+00:00",
  "count": 13,
  "message": "Şifre denemelerinden sonra 'deploy' hesabına giriş yapıldı",
  "evidence": { "user": "deploy", "failed_attempts": 12 }
}
```

Excel gibi bir tablo programında açmak için `--csv report.csv` kullan. Her satır bir uyarıdır. Panelin üstündeki CSV bağlantısı aynı dosyayı indirir.

## Kurulum

Python 3.10 veya üstü gerekir.

```bash
git clone https://github.com/ZeynepSelinBuyruk/mini-siem.git
cd mini-siem
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Kendi loglarınla kullanma

```bash
python -m mini_siem --ssh auth.log --web access.log --firewall ufw.log
```

Seçeneklerin hepsi isteğe bağlıdır ve aynı seçenek birden çok kez verilebilir. Bütün seçenekler için: `python -m mini_siem --help`.

| Seçenek | Beklenen biçim |
|---|---|
| `--ssh` | OpenSSH kayıtları (`/var/log/auth.log`) |
| `--web` | Apache/Nginx "combined" biçimi (`access.log`) |
| `--firewall` | UFW engelleme kayıtları (`/var/log/ufw.log`) |
| `--nginx-error` | Nginx hata kayıtlarındaki yanlış parolalar (`/var/log/nginx/error.log`) |

Logrotate'in sıkıştırdığı eski loglar açmaya gerek kalmadan okunur:

```bash
python -m mini_siem --ssh /var/log/auth.log --ssh /var/log/auth.log.2.gz
```

Bütün zamanlar UTC'ye çevrilir. Saat dilimi yazmayan syslog satırları UTC kabul edilir.

### Zaman aralığı

Büyük bir logda yalnızca ilgilendiğin zamana bakmak için `--since` ve `--until` kullan. Şu andan geriye süre (`30m`, `24h`, `7d`) veya UTC tarih yazılabilir:

```bash
python -m mini_siem --ssh /var/log/auth.log --since 24h
python -m mini_siem --demo --since 2026-12-20T09:00 --until 2026-12-20T10:00
```

İkinci komutun çıktısı:

```text
57 olay incelendi, 5 uyarı, 1 şüpheli IP

YÜKSEK  2026-12-20 09:41:00  198.51.100.77    2 istekte SQL injection kalıbı
YÜKSEK  2026-12-20 09:41:20  198.51.100.77    1 istekte Path traversal kalıbı
YÜKSEK  2026-12-20 09:41:30  198.51.100.77    1 istekte XSS kalıbı
DÜŞÜK   2026-12-20 09:30:00  198.51.100.77    20 farklı sayfa arandı (404)
DÜŞÜK   2026-12-20 09:30:00  198.51.100.77    24 istekte tarama aracı: gobuster, sqlmap
```

Saat yazılmayan tarih o günün başı (00:00) sayılır. Aralığın dışında başlayan bir saldırının yalnızca içeride kalan kısmı sayılır.

### Güvenilen IP'ler

Kendi zafiyet tarayıcın veya izleme sunucun da kurallara takılır. `--trust` bu adreslerin uyarılarını gizler; tek IP veya ağ alır ve birden çok kez verilebilir:

```bash
python -m mini_siem --demo --trust 198.51.100.77 --trust 203.0.113.0/24
```

```text
Not: güvenilen IP'lerden gelen 8 uyarı gizlendi.
529 olay incelendi, 2 uyarı, 1 şüpheli IP

KRİTİK  2026-12-20 14:05:00  198.51.100.23    Şifre denemelerinden sonra 'deploy' hesabına giriş yapıldı
YÜKSEK  2026-12-20 14:05:00  198.51.100.23    12 başarısız SSH girişi, 1 farklı kullanıcı adı
```

Kaç uyarının gizlendiği raporla birlikte yazılır. Kritik uyarılar ise hiç gizlenmez, çünkü güvenilen bir makine de ele geçirilebilir. Canlı izlemede yalnızca ilk raporda gizlenenler sayılır.

### Canlı izleme

`--follow` önce dosyadaki kayıtların raporunu yazar, sonra dosyaya eklenen satırları izler ve yeni uyarıları geldikçe gösterir. Durdurmak için `Ctrl+C`.

```bash
python -m mini_siem --ssh /var/log/auth.log --follow
```

Denemek için boş bir log aç, izlemeyi başlat ve **ikinci bir terminalden** örnek kayıtları ekle:

```bash
touch canli.log
python -m mini_siem --ssh canli.log --year 2026 --follow

# ikinci terminalde:
cat sample_logs/auth.log >> canli.log
```

```text
0 olay incelendi, 0 uyarı, 0 şüpheli IP

Uyarı yok.

Canlı izleniyor, durdurmak için Ctrl+C.
KRİTİK  2026-12-20 14:05:00  198.51.100.23    Şifre denemelerinden sonra 'deploy' hesabına giriş yapıldı
YÜKSEK  2026-12-20 03:12:00  203.0.113.45     40 başarısız SSH girişi, 8 farklı kullanıcı adı
YÜKSEK  2026-12-20 14:05:00  198.51.100.23    12 başarısız SSH girişi, 1 farklı kullanıcı adı
```

Süren bir saldırı tek uyarı olarak yazılır, her yeni satırda tekrarlanmaz. Log döndürme (logrotate) sonrasında izleme yeni dosyayla devam eder. `--follow`; `--demo`, `--json`, `--csv` ve `--until` ile birlikte kullanılamaz, `.gz` dosyalarını izlemez.

Aynı izlemeyi web panelinde görmek için `--serve` ekle:

```bash
python -m mini_siem --ssh /var/log/auth.log --follow --serve
```

Panel 5 saniyede bir yenilenir; bir "Kanıt" bölümü açıkken okuman bölünmesin diye bekler. Yeni uyarılar terminale de yazılmaya devam eder.

## Kurallar

| Kural | Ne zaman uyarır? | Önem | MITRE ATT&CK |
|---|---|---|---|
| `ssh_login_after_brute_force` | Şifre denemelerinden sonraki 10 dakika içinde aynı IP giriş yaparsa | Kritik | [T1078](https://attack.mitre.org/techniques/T1078/) |
| `ssh_brute_force` | Aynı IP 2 dakikada 5 başarısız giriş yaparsa | Yüksek | [T1110](https://attack.mitre.org/techniques/T1110/) |
| `ssh_distributed_brute_force` | 10 dakikada 10 farklı IP aynı hesaba başarısız giriş yaparsa | Yüksek | [T1110](https://attack.mitre.org/techniques/T1110/) |
| `ssh_login_after_distributed_brute_force` | Dağıtık saldırıya katılan bir IP, son denemeden sonraki 10 dakika içinde aynı hesaba girerse | Kritik | [T1078](https://attack.mitre.org/techniques/T1078/) |
| `http_brute_force` | Aynı IP, Nginx'in parola korumalı sayfasında 2 dakikada 5 yanlış parola denerse | Yüksek | [T1110](https://attack.mitre.org/techniques/T1110/) |
| `web_attack_pattern` | Adreste veya User-Agent başlığında SQL injection, path traversal, XSS, komut enjeksiyonu veya Log4Shell kalıbı varsa | Yüksek | [T1190](https://attack.mitre.org/techniques/T1190/) |
| `web_sensitive_file` | Sunucu `.env`, `.git/`, SSH anahtarı veya `.sql` yedeği gibi bir dosyayı verirse (200/206) | Yüksek | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) |
| `port_scan` | Aynı IP 1 dakikada 10 farklı porta bağlanmayı denerse | Orta | [T1046](https://attack.mitre.org/techniques/T1046/) |
| `request_flood` | Aynı IP 1 dakikada 100 istek gönderirse | Orta | [T1499](https://attack.mitre.org/techniques/T1499/) |
| `web_path_scan` | Aynı IP 1 dakikada 15 farklı olmayan sayfa ararsa | Düşük | [T1595](https://attack.mitre.org/techniques/T1595/) |
| `web_scanner_agent` | İstek sqlmap, nikto, gobuster gibi bir tarama aracının User-Agent'ıyla gelirse | Düşük | [T1595](https://attack.mitre.org/techniques/T1595/) |

Örnek loglarda `.env` isteği 404 aldığı için `web_sensitive_file` uyarısı çıkmaz. Kuralı görmek için isteğin başarılı olduğu tek satırlık bir log yeter:

```bash
echo '203.0.113.5 - - [20/Dec/2026:13:00:00 +0000] "GET /.env HTTP/1.1" 200 12 "-" "curl/8"' > sizinti.log
python -m mini_siem --web sizinti.log
```

```text
1 olay incelendi, 1 uyarı, 1 şüpheli IP

YÜKSEK  2026-12-20 13:00:00  203.0.113.5      Sunucu hassas dosya verdi: ayar dosyası (.env)
```

Dağıtık saldırıda her IP yalnızca birkaç kez dener, bu yüzden tek tek bakınca masum görünür. Küçük bir örnek:

```bash
for i in $(seq 10 19); do
  echo "Dec 20 10:15:$i lab sshd[1]: Failed password for deploy from 203.0.113.$i port 1 ssh2"
done > dagitik.log
echo "Dec 20 10:16:00 lab sshd[1]: Accepted password for deploy from 203.0.113.14 port 1 ssh2" >> dagitik.log
python -m mini_siem --ssh dagitik.log --year 2026
```

```text
11 olay incelendi, 2 uyarı, 10 şüpheli IP

KRİTİK  2026-12-20 10:15:10  203.0.113.14     10 IP'li dağıtık saldırıdan sonra 'deploy' hesabına giriş yapıldı
YÜKSEK  2026-12-20 10:15:10  203.0.113.10     'deploy' hesabına 10 farklı IP'den 10 başarısız SSH girişi
```

Süreye bağlı kurallar kayan zaman penceresi kullanır. Uzun süren tek bir saldırı yüzlerce değil, tek uyarı üretir. Eşikler [`rules.py`](mini_siem/rules.py) dosyasındaki `Settings` sınıfındadır.

### Eşikleri değiştirme

Her ağın normal trafiği farklıdır. Eşikleri kodu değiştirmeden ayarlamak için [`ayarlar.ornek.json`](ayarlar.ornek.json) dosyasını kopyala, istediğin satırları değiştir ve `--config` ile ver:

```bash
python -m mini_siem --demo --config ayarlar.json
```

Ortamına uymayan bir kuralı kapatmak için adını `disabled_rules` listesine yaz: `"disabled_rules": ["request_flood"]`.

Dosyada yazmayan ayarlar varsayılan değerinde kalır. Yanlış yazılmış bir ayar varsa program hangisi olduğunu söyleyip durur.

## Nasıl çalışır?

```text
log dosyaları ─→ parsers.py ─→ rules.py ─→ report.py     (terminal, JSON, CSV)
                  (Event)       (Alert)  └→ dashboard.py  (web paneli)
```

`--follow` ile aynı zinciri [`watch.py`](mini_siem/watch.py) her yeni satır grubu için yeniden çalıştırır.

Loglardaki metnin bir kısmını saldırgan yazar, bu yüzden araç loga güvenmez:

- Kullanıcı adının içine sahte IP yazmak, uyarıdaki IP'yi değiştirmez.
- Terminal raporundaki kontrol karakterleri temizlenir.
- Panel log metnini HTML olarak çalıştırmaz ve yalnızca kendi bilgisayarından açılır.

## Testler

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Testler her push'ta GitHub Actions'ta Python 3.10 ve 3.13 ile çalışır.

Örnek logları yeniden üretmek için: `python scripts/make_sample_logs.py`.

## Sınırlar

- Canlı izleme son 1 saatte okunan en fazla 50.000 olayı aklında tutar; daha eski uyarılar canlı panelden düşer, daha uzun süren saldırılar yeniden bildirilebilir.
- Çok sayıda IP'ye dağıtılmış saldırıları yalnızca SSH'ta ve hepsi aynı hesabı denediğinde birleştirir.
- Dağıtık saldırı sürerken aynı hesapta şifresini yanlış yazıp sonra giren gerçek kullanıcı da kritik uyarı üretir. Girişi kullanıcıya sorup doğrulamak gerekir.
- Web kalıpları yalnızca istek adresine ve User-Agent başlığına bakar. POST gövdesi access.log'da bulunmaz.
- Hassas dosya kuralı yalnızca durum koduna bakar. Olmayan sayfalara da 200 dönen siteler (tek sayfalık uygulamalar gibi) yanlış uyarı üretebilir.
- Tarama aracı kuralı User-Agent başlığına güvenir. Saldırgan bu başlığı kolayca değiştirebilir, yani uyarı çıkmaması tarama olmadığı anlamına gelmez.
- Port taraması tespiti yalnızca güvenlik duvarının engellediği bağlantıları görür.

## Yasal uyarı

Bu proje eğitim amaçlıdır. Yalnızca kendi lab ortamında veya incelemek için açık iznin olan sistemlerin loglarıyla kullan. Örnek loglar uydurmadır; dış IP'ler belgeler için ayrılmış aralıklardan gelir (RFC 5737).
