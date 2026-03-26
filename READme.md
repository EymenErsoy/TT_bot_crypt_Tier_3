🛡️ VaultPro: Onion-Routed E2EE Messaging Protocol
VaultPro, güvensiz ağ katmanları üzerinde yüksek entropili şifreleme ve Tor izolasyonu sağlayan deneysel bir End-to-End Encryption (E2EE) iletişim protokolüdür. Bu sistem, ağ trafiği analizi ve veri sızıntılarına karşı çok katmanlı bir savunma mekanizması sunar.

⚖️ YASAL UYARI VE SORUMLULUK REDDİ (LEGAL DISCLAIMER)
LÜTFEN DİKKATLİCE OKUYUNUZ.

Bu yazılımın indirilmesi, kopyalanması veya kullanılmasıyla birlikte aşağıdaki şartları kabul etmiş sayılırsınız:

Eğitim Amaçlı Kullanım: Bu proje yalnızca siber güvenlik araştırmaları, kriptografi eğitimleri ve ağ güvenliği testleri amacıyla geliştirilmiştir.

Sorumluluk Reddi: Yazılım "olduğu gibi" (as-is) sunulmaktadır. Geliştirici, yazılımın kullanımından doğabilecek doğrudan, dolaylı, arızi veya sonuç olarak ortaya çıkan hiçbir zarardan (veri kaybı, donanım hasarı, yasal yaptırımlar vb.) sorumlu tutulamaz.

Yasal Uyumluluk: Bu yazılımın yerel yasalarca yasaklanmış faaliyetlerde kullanılması kesinlikle yasaktır. Kullanıcı, bulunduğu ülkenin bilişim suçları, kriptografi ihracat kısıtlamaları ve telekomünikasyon yasalarına uymakla bizzat yükümlüdür.

Kötüye Kullanım: Yazılımın herhangi bir illegal aktivite, yetkisiz erişim veya zararlı faaliyet için kullanılması durumunda tüm hukuki ve cezai sorumluluk münhasıran kullanıcıya aittir.

Garanti Verilmemesi: Geliştirici, yazılımın kesintisiz çalışacağını, tamamen hatasız olduğunu veya tüm saldırı vektörlerine karşı %100 koruma sağlayacağını garanti etmez.

🧩 Teknik Mimari Özellikleri
Tor-Only Enforcement (Kill-Switch): Bot, SOCKS5h protokolü üzerinden zorunlu bir Tor tünellemesi kullanır; Tor bağlantısı doğrulanmadığı sürece operasyon başlatılmaz (Real IP Leak Protection).

Kriptografik Çekirdek: 7 katmanlı kullanıcı anahtarları, Argon2id (Memory-hard) algoritması ile işlenerek yüksek entropili bir Master Key türetilir.

Authenticated Encryption: Mesajlar AES-256-GCM modunda şifrelenerek hem gizlilik hem de veri bütünlüğü (Integrity) garanti altına alınır.

Anti-Replay Mechanism: Her mesaj benzersiz bir nonce ve 8-byte zaman damgası içerir; bayat veya tekrar eden mesajlar sistem tarafından otomatik olarak reddedilir.

Ephemeral Memory (TTL): Çözülen mesajlar RAM üzerinde geçici olarak tutulur ve 90 saniye sonra hem bellekten hem de arayüzden asenkron olarak imha edilir.

Noise Generation: Trafik analizi saldırılarını zorlaştırmak için grup içerisinde periyodik olarak sahte şifreli veri blokları üretilir.