# Minecraft entegrasyonu: istemci ↔ Folia eklentisi protokolü

Sürüm: istemci 7.0.14 · hedef: Folia / Minecraft Java 1.21.11 · imza kataloğu: Craftlime v3.0.0

## 1. Rol dağılımı

| Taraf | Ne yapar |
|---|---|
| **İstemci (NoEscapeAC, oyuncunun bilgisayarı)** | Tüm hile kontrolleri burada çalışır: JVM argümanları, `-javaagent`, mods klasörü (jar içi sınıflar, manifest, gömülü ikililer), diğer süreçler ve JVM'e yüklenen her sınıf (JVMTI ajanı). Bulguları imzalı rapor olarak eklentiye gönderir. |
| **Eklenti (sen yazıyorsun)** | **Sunucu tarafında hiçbir hile kontrolü yapmaz.** Yalnızca (1) raporu doğrular, (2) oyuncuyla eşleştirir, (3) kendi politikasıyla bildirim/kick/ban kararı verir, (4) istemcinin canlılığını (heartbeat) izler. |

İstemci kimseyi banlamaz; `ban_recommended` bir **tavsiyedir**. Karar eklentidedir.

## 2. İstemci kurulumu (oyuncu tarafı)

1. Oyun JVM'ine ajan: `-agentpath:/yol/libnoescape_jvmti.so=catalog=/yol/craftlime_signatures.v3.0.0.json,log=/yol/agent.jsonl` (Windows: `noescape_jvmti.dll`). Katalog yüklenemezse ajan JVM'e girmez (fail closed).
2. Harici izleyici (aynı makinede, ayrı süreç ya da başlatıcıya gömülü), SDK ile:
   ```c
   NoEscape_Init(&cfg);   // cfg.panel_url = eklentinin HTTP adresi, cfg.secret_key = ortak sır
   NoEscape_EnableMinecraft(catalog, "/yol/agent.jsonl", "strict_competitive", 5000);
   ```
3. İstemci, oyunun başlatma argümanlarından `username`, `uuid`, `version`, loader ve sunucu adresini okur. **`--accessToken` asla okunup saklanmaz ya da gönderilmez** (yalnızca varlığı kaydedilir).

## 3. Taşıma ve imza

- HTTP(S), JSON gövde. TLS kullanılıyorsa istemci SPKI pin'i doğrular (`NoEscape_SetPanelPin`). Üretimde **mutlaka TLS**.
- Her POST: `X-NoEscape-Signature: hex(HMAC-SHA256(secret, ham_gövde_baytları))`. Doğrulamayı **ham baytlar** üzerinden yap, JSON'u yeniden serileştirme.
- Her gövde `timestamp` (unix sn) ve tek kullanımlık `nonce` (≥16 karakter) taşır. Eklenti: `|now - timestamp| ≤ 300 sn` ve nonce daha önce görülmemiş olmalı (nonce'ları 600 sn sakla).
- Gövde sınırı: 64 KiB. Gövde > sınır → 413.

## 4. Uç noktalar

| Yöntem | Yol | Amaç |
|---|---|---|
| POST | `/heartbeat` | Canlılık. Gövdede `mc` (kimlik) var. Yanıt: 200 `{"ok":true}` |
| POST | `/minecraft/report` | Bulgu raporu (aşağıda) |
| POST | `/alert` | Motorun kendi ban raporu (`type`, `severity`, `details`, `mc`) |
| GET | `/check?hwid=H&nonce=N` | Küresel ban sorgusu. Yanıt `{"banned":bool,"signature":hex(HMAC(secret,"H:0|1:N"))}` |

Referans uygulama: `tools/reference_server.py` (HTTP + HMAC + replay koruması + rapor doğrulaması).

### 4.1 `mc` kimlik nesnesi

```json
{"uuid":"069a79f4-44e9-4726-a5be-fca90e38aaf5","username":"Steve","server":"mc.ornek.net",
 "version":"1.21.11","loader":"fabric","launcher":"prism"}
```
Alanlar **istemcinin beyanıdır**; kötü niyetli istemci yalan söyleyebilir. Eklenti, `uuid` değerini **sunucuya bağlı gerçek oyuncuyla** eşleştirmeli ve yalnızca onaylanan oyuncuya işlem yapmalı. Bir makinede birden çok istemci varsa `mc` alanları boş gelir: bu raporu bir oyuncuya atfetme.

### 4.2 `/minecraft/report` gövdesi

```json
{
  "hwid":"…", "timestamp":1760000000, "nonce":"…", "key_id":"default-v1", "build_version":"7.0.14",
  "mc":{…},
  "session_id":"rastgele, istemci çalışması başına",
  "sequence":7,
  "catalog_version":"craftlime-3.0.0",
  "confidence":"none|low|medium|high",
  "corroborated":true,
  "ban_recommended":true,
  "coverage_gaps":0,
  "observations":[ {gözlem}, … ]
}
```

- `sequence`: oturum içinde artar; atlama = kayıp rapor.
- `corroborated`: ≥2 bağımsız kaynak `EVIDENCE` verdi.
- `ban_recommended`: `confidence == "high"`.
- `coverage_gaps`: bakılamayan yer sayısı.

Gözlem:
```json
{"type":"MINECRAFT_CHEAT_CLIENT","severity":3,"verdict":"EVIDENCE","score":330,
 "subject":"/…/mods/x.jar","summary":"cheat client evidence in x.jar","sha256":"…","pid":1234,
 "key":"jar|…","evidence":["rule:…","record:client_path:com/anubis/"]}
```

`type`: `MINECRAFT_CHEAT_CLIENT` · `MINECRAFT_SUSPICIOUS_ARTIFACT` · `MINECRAFT_JVM_ARGUMENT` · `MINECRAFT_TOOL_PROCESS` · `MINECRAFT_FORENSIC_ARTIFACT` · `MINECRAFT_COVERAGE_GAP`.
`verdict`: `EVIDENCE` (≥100 puan) · `REVIEW` (≥40) · `NOTE` · `COVERAGE`.
`severity`: 0 INFO … 5 FATAL_BAN. `key` kaynağı belli eder: `jar|` (diskteki jar), `mem|`/`redef|` (JVM belleği), `ses|`/`rule|` (başlatma argümanları), `for|` (makine adli kontrolleri). `for|` ayrı bir bağımsız kaynak sayılır: örn. Prefetch'te enjektör izi + diskte hile jar'ı → `corroborated`.

Başarılı yanıt: 200 `{"ok":true,"accepted":N,"sequence_gap":bool}`. 4xx/5xx/ağ hatası → istemci üstel geri çekilmeyle yeniden dener; rapor kaybolmaz (500 öğeye kadar bekletilir, taşarsa en düşük önemli olan atılır).

## 5. Güven kuralları ve önerilen politika

- **Tek jar kararı ban değildir.** Gerçek örnekler: meşru Java ajanları ve devasa birleşik jar'lar da `EVIDENCE` alabilir. Bu yüzden `high` yalnızca iki bağımsız kaynak (örn. diskteki jar + bellekteki sınıf) uyuşunca olur.
- Önerilen eşleme: `high` → ban (kayıt + delil sakla) · `medium` → oyuncuyu izlemeye al/yetkililere bildir · `low` → yalnızca kaydet · `coverage_gaps > 0` → "temiz doğrulanamadı" say (örn. rekabetçi modda kick, SMP'de serbest).
- `RESTRICTED` modlar (freecam, fullbright, WorldDownloader…) hile değil, sunucu kuralıdır; `policy_profile` (`strict_competitive`, `survival_smp`, `anarchy_creative`) bunu belirler. Profil içeriği **taslaktır**, kendi kurallarına göre düzenle.
- **Heartbeat zorunluluğu senin politikandır:** sunucu tarafında hile kontrolü olmadığı için, AC'yi hiç çalıştırmayan oyuncuyu ancak "heartbeat yok" ile yakalarsın. Önerilen: katılımdan sonra N saniye içinde `mc.uuid` ile heartbeat gelmezse kick; heartbeat birkaç aralık kesilirse kick. İstemci kapatılırsa/engellenirse bu tek sinyal kalır.
- Aynı `session_id` için sıra dışı/yinelenen `sequence` şüphelidir (referans sunucu 409 döner).

## 6. Folia notları (eklenti yazarı için)

- HTTP işleyicisini **bölge (region) iş parçacıklarında çalıştırma**; kendi HTTP iş parçacığında işle. Oyuncuya işlem (kick/ban) gerekirse `player.getScheduler().run(plugin, task, retired)` ile oyuncunun bölgesine geç. `Bukkit.getScheduler()` Folia'da desteklenmez; `GlobalRegionScheduler` / `AsyncScheduler` kullan.
- Oyuncu eşleştirme: `Bukkit.getPlayer(UUID)`; sunucuya bağlı olmayan UUID için gelen rapor atfedilmez, yalnızca kaydedilir.
- HMAC doğrulama (Java): `Mac.getInstance("HmacSHA256")`, karşılaştırmayı `MessageDigest.isEqual` ile yap.
- (Folia/Paper API ayrıntıları sürüme göre değişir; bu bölüm yönlendirmedir, API çağrılarını kendi sürümünde doğrula.)

## 7. Güvenlik notları ve bilinen sınırlar

- İstemci oyuncunun makinesinde çalışır; yeterince yetkin bir saldırgan istemciyi yamalayıp "temiz" rapor üretebilir. Karşı önlemler: heartbeat'te kod doğrulama (attestation), `server_public_key` (Ed25519) ve heartbeat zorunluluğu. Protokol bu riski ortadan kaldırmaz, görünür kılar.
- Ortak sır istemci ikilisinden çıkarılabilir; her sunucu için ayrı sır kullan, sızıntıda döndür (`key_id`).
- Ajan sınıf **içeriğini** (sabit havuzu) puanlar; bayt kodunu çalıştırmaz. JVM dışı hileler (DMA, çekirdek sürücüleri) bu katmanın dışındadır.
- Henüz yok (yol haritası): HotSpot süreç-dışı sınıf envanteri (VMStructs); Amcache.hve ve ShimCache ayrıştırma, Geri Dönüşüm Kutusu ve `fabric_processed_orphans` kontrolleri (istemci bunları `forensics:not-implemented` bilgi notuyla açıkça bildirir). Ajan Windows'ta henüz gerçek JVM'de denenmedi (CI yalnızca derliyor).

## 8. Windows adli kontroller (`for|`)

Katalogdaki `forensic_checks` istemcide değerlendirilir (Windows; Linux'ta yalnızca taşınabilir olanlar çalışır). Okunamayan her kaynak `MINECRAFT_COVERAGE_GAP` olur, asla "temiz" sayılmaz.

| Kontrol | Kaynak | Not |
|---|---|---|
| `svc_sysmain` / `svc_pcasvc` / `svc_dps` / `svc_eventlog` | Servis denetim yöneticisi | durmuş/yok = bulgu |
| `evt_security_cleared` (1102, 30g) / `evt_system_cleared` (104, 30g) / `evt_time_changed` (4616, 7g, sistem dışı süreç) / `defender_realtime_off` (5001) | Olay günlüğü (wevtapi) | Security günlüğü yönetici ister; yoksa kapsam boşluğu |
| `defender_exclusion_game_path` | `HKLM\...\Windows Defender\Exclusions\Paths` | yönetici ister |
| `prefetch_missing_or_stale` + yürütme izi | `C:\Windows\Prefetch\*.pf` dosya adları | SysMain çalışırken boş/7 günden eski = bulgu. Adlar kataloğa (`macro_process`, `injector_tool`…) verilir |
| `appcompat_pca` | `PcaAppLaunchDic.txt` | Win11 22H2+ |
| BAM (`amcache_shimcache_bam` kısmı) | `...\Services\bam\State\UserSettings` | son çalıştırma zamanı → `ranWithin24h` |
| `loaded_vulnerable_driver` | `EnumDeviceDrivers` | yüklü sürücü adları |
| `usb_microcontroller_history` | `...\Enum\USB` VID | yalnızca bilgi amaçlı (düşük ağırlık) |
| `usn_journal_reset` | `FSCTL_QUERY_USN_JOURNAL` | günlük 14 günden yeni = bulgu; yönetici ister |
| `javaw_unknown_module` | `EnumProcessModulesEx` + `WinVerifyTrust` | imzasız ve izin listesinde olmayan modül |
| `launcher_profile_jvm_args` | `launcher_profiles.json` `javaArgs`, Prism/MultiMC `instance.cfg` | JVM argüman imzalarıyla |
| `mc_loaded_vs_present` | `logs/latest.log` ↔ mods klasörü mod kimlikleri | son oturumda yüklenip şimdi olmayan mod |

Hiçbiri tek başına ban nedeni değildir: servis kapatmak ya da günlük temizlemek meşru nedenlerle de olur; bunlar `REVIEW` düzeyindedir ve politikanda bağlam olarak kullanılmalıdır.
