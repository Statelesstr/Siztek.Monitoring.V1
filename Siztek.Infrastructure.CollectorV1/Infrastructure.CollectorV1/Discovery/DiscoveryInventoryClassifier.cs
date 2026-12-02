namespace Siztek.Infrastructure.Collector.Discovery;

// HTTP codes are weak hints, not device identities. Confirmed fingerprints take precedence.
internal static class DiscoveryInventoryClassifier
{
    internal static string Category(int status) => status switch
    {
        200 => "Olası Yazıcı Cihazı",
        301 or 302 => "Olası Ağ / IoT Cihazı",
        401 or 403 => "Kimlik Doğrulaması Gerektiren Cihaz",
        _ => "Belirlenemeyen Envanter Tipi"
    };
    internal static string Product(int status) => status switch
    {
        200 => "Web arayüzü (cihaz tipi doğrulanmadı)",
        301 or 302 => "Web yönlendirmesi (cihaz tipi doğrulanmadı)",
        401 or 403 => "Yetkilendirme isteyen web servisi",
        _ => "Yönetim servisi doğrulanamadı"
    };
    internal static string Evidence(HttpProbe probe) => probe.StatusCode switch
    {
        0 => "TCP 443 açık; HTTPS yanıtı alınamadı; yönetim bağlantısı kurulamadı" +
             (string.IsNullOrWhiteSpace(probe.Error) ? "" : $"; Hata={probe.Error}"),
        200 => "HTTP 200; web servisi aktif; cihaz türü doğrulanmadı",
        301 or 302 => $"HTTP {probe.StatusCode}; web yönlendirmesi aktif; cihaz türü doğrulanmadı",
        401 or 403 => $"HTTP {probe.StatusCode}; servis aktif; kimlik doğrulaması/yetki gerekli",
        _ => $"HTTP {probe.StatusCode}; yönetim protokolü doğrulanamadı"
    };
}
