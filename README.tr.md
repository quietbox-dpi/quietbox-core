# quietbox-core

[English](README.md) · Türkçe · [Русский](README.ru.md)

DPI tabanlı site engellerini aşan quietbox'ın motoru. Üç kütüphaneden oluşan bir
Rust çalışma alanıdır; arayüzü ve platforma özgü hiçbir şeyi yoktur.

- `core-engine`: DPI cihazlarını şaşırtan bölünmüş, sahte ve başka biçimlerde değiştirilmiş TCP ve UDP (QUIC)
  paketlerini oluşturur. Seçenek adları [zapret](https://github.com/bol-van/zapret)'i izler;
  uygulama bize aittir. Paketler yerine akışlarla çalışan bir proxy modu da vardır.
- `dns-resolver`: HTTPS, TLS ve düz UDP/TCP üzerinden DNS, yerel bir çözümleyici ve
  müdahale edilmiş yanıtları fark eden bir hız testi.
- `blockcheck`: hangi sitelerin engelli olduğunu ve onları en hızlı hangi stratejinin
  açtığını bulur.

## Ne nerede

- Bu depo: motor ve uygulamaların paylaştığı yapılandırma dosyası.
- [quietbox-common](https://github.com/quietbox-dpi/quietbox-common): test edilecek engelli siteler, tek bir TOML dosyası.
- Uygulama depoları: arayüz, arka plan servisi, güvenlik duvarı kuralları.

## Derleme ve test

    cargo test
    cargo clippy --all-targets -- -D warnings

DNS hız testini ve blockcheck'i kendi bağlantınızda denemek için (root gerekmez):

    cargo run -p blockcheck --example scan -- discord.com roblox.com

## Notlar

- Uygulamaların CI'ı ve sürümleri bu deponun gönderilmiş en yeni commit'ini derler. Burada sürüm yükseltmek gerekmez.
- `Config`, `Profile` ve `Strategy` kullanıcıların yapılandırma dosyalarıdır. Bir anahtarın adını değiştirmek veya
  eskiden kabul edilen bir bayrağı reddetmek mevcut dosyaları bozar.
- Uygulamalar hata iletilerini metinlerini eşleştirerek çevirir; burada birinin ifadesini değiştirmek oradaki çevirisini bozar.
- `cargo fmt` çalıştırmayın, neredeyse her dosyayı yeniden yazar.
