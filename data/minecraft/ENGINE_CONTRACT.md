# Craftlime İmza Veritabanı v3.0 — Motor Sözleşmesi

Bu belge, `craftlime_signatures.v3.0.0.json` dosyasını okuyan motorun **ne yapması gerektiğini** tanımlar. Belirsiz kalan her nokta için çalıştırılabilir tanım `tools/refmatch.js` dosyasındadır (referans eşleştirici); bu belge ile o dosya çelişirse **kod esastır**, çelişkiyi hata olarak bildirin.

> **Okuma sırası:** (1) bu belge → (2) `craftlime_signatures.v3.0.0.json` (tek gerçek kaynak) → (3) `tools/refmatch.js` → (4) `tests/*.json`. `Craftlime_Imza_Veritabani.v3.0.0.txt` yalnızca insan için üretilmiş dökümdür; motor onu **okumamalı**.

---

## 1. Dosya yapısı

```
meta              sürüm, kanonik biçim tanımı, sayımlar
types             38 kayıt türünün sözleşmesi (katman, eşleştirme kipi, kapsam, ağırlık, üst sınır)
scoring           şiddet ağırlıkları, kural ağırlıkları, politika ağırlığı, karar eşikleri
rules             34 kural (17 kombinasyon / 11 anomali / 3 yapısal parmak izi / 3 küme)
lists             popüler mod kimlik haritası, meşru Java önekleri, meşru istisnalar, güvenilir yayıncılar, doğrulama politikası, tarama kökleri, xray listeleri
policy            RESTRICTED grupları + 3 profil
forensic_checks   20 sistem/adli bilişim kontrolü (motor düzeyinde)
records           tüm imzalar (1 satır = 1 kayıt)
```

### 1.1 Kayıt alanları

| alan | anlam |
|---|---|
| `type` | `types` içindeki bir anahtar. Eşleştirme kipi, kapsam, ağırlık oradan gelir. |
| `value` | İmza. **Her zaman küçük harf.** Ad türlerinde (`types.<t>.canonical=true`) kanonik biçimde (yalnızca `[a-z0-9]`). |
| `sev` | `LOW/MEDIUM/HIGH/CRITICAL` — yalnızca `weightBy:"sev"` türlerinde. Tek isabetin alt sınırıdır; yükseltme `rules` ile yapılır. |
| `d` | İnsan okunur açıklama. |
| `status` | **yok = etkin.** `candidate` = gölge mod. `quarantine` = hiç eşleştirilmez. |
| `conf` | `candidate` kayıtlarda `medium`. |
| `origin` | yok = v2.0/v2.1'den taşındı. `"3.0"` = v3.0'da eklendi. |
| `match`, `scope` | Türün varsayılanını **kayıt başına** geçersiz kılar (ör. `wdl` → `exact_constant`, yalnızca `mod_id`). |
| `group` | `restricted_mod`: politika grubu. |
| `cluster` | `cluster_term`: küme adı. |
| `tags` | `malware_marker`: `exfil recon exec download persist target family`. Kural referansları (`tag:exfil`) bunları kullanır. |
| `sevWas` | v2.0'daki şiddet (v2.1 düşürmeleri için; bilgi amaçlı). |
| `corroborated` | v2.0 `CORROBORATED_*` listesinde: tek başına zayıf, başka sinyalle güçlenir. |

### 1.2 `status` anlamı (en önemli kural)

| status | eşleşir mi | puanı etkiler mi | kurallara katılır mı | loglanır mı |
|---|---|---|---|---|
| (yok) / `active` | evet | evet | etkin kurallar evet | evet |
| `candidate` | evet | **hayır (ağırlık 0)** | yalnızca aday kurallar | **evet, `shadow` olarak** |
| `quarantine` | **hayır** | hayır | hayır | hayır |

Aday kayıtlar/kurallar gerçek veride ne kadar tetiklendiğini ölçmek içindir. **Gölge kayıtları ve kuralları loglayın**; yanlış-pozitif oranı kabul edilebilir çıkanı `status` alanını silerek etkinleştirin. Etkin bir kural aday bir kayda dayanamaz (`validate.js` bunu reddeder).

---

## 2. Normalleştirme

### 2.1 Kanonik biçim
`canon(s) = s.toLowerCase()` sonra `[a-z0-9]` dışındaki **her karakteri** sil. `Auto-Anchor`, `auto_anchor`, `AutoAnchor` → `autoanchor`.

### 2.2 Tokenizasyon (`tokens`)
Metni şu sınırlarda böl, küçük harfe çevir, boşları at:
1. alfanümerik olmayan karakter,
2. `küçük→BÜYÜK` (`autoAnchor` → `auto anchor`),
3. `BÜYÜKBüyük` (akronim sonu; `HTTPServer` → `http server`),
4. `harf↔rakam` (`Vape-V3` → `vape v 3`).

### 2.3 N-gram
Ardışık **1 ile 4 token** birleştirilir (`vape`, `vapev`, `vapev3`, …). Bir `token_ngram` kaydı, `canon(value)` bu kümede varsa eşleşir. **Alt dizge araması yapılmaz**: `ScaffoldingBlock` → `scaffolding`, `block`, `scaffoldingblock` verir; `scaffold` içermez. `SmokerBlock` → `smok` içermez.

**En özgül kazanır:** aynı girdi metninde aynı türden birden çok kayıt eşleşirse, kanonik değeri daha uzun bir eşleşmenin içinde kalan kısa kayıt atılır (`xenos64` varken `xenos` sayılmaz).

### 2.4 Yol normalleştirme
`\` → `/`, küçük harf. `path_segment` kaydı (`/` ile biter) şu durumda eşleşir: metnin başında, ya da `/ [ ; ( boşluk` karakterinden **hemen sonra**, ya da JVM tanımlayıcısında `L` önekinden sonra (`Lkopamed/raven/Main;`) bulunuyorsa. Sabit dizelerde ayrıca `.` → `/` çevrilmiş biçim de denenir (`net.wurstclient.X`). `xkopamed/raven/` **eşleşmez**.

### 2.5 Host normalleştirme
Şema, kullanıcı bilgisi, port ve sondaki nokta atılır; küçük harf. `host_suffix`: `host == v` veya `host.endsWith("." + v)`. Kayıt değeri yol içeriyorsa (`github.com/fabricmc/`) yol öneki de aynı biçimde (küçük harf) karşılaştırılır. `label_prefix` (`anonfiles.`): son etiket (TLD) hariç herhangi bir etiket `anonfiles`'a eşitse eşleşir. **Alt dizge yoktur:** `olive.com` ≠ `live.com`, `cdn.modrinth.com.evil.ru` ≠ `cdn.modrinth.com`.

---

## 3. Tür tablosu (otomatik üretildi)

`types` bölümü sözleşmenin kendisidir; bu tablo onun görünümüdür.

| tür | katman | eşleştirme | ağırlık | kapsam (scope) | kayıt |
|---|---|---|---|---|---:|
| `client_identity` | STRICT | `token_ngram` | 100 | jar_name, file_name, class_path, manifest, mod_id, string_constant, process_name | 302 |
| `client_path` | STRICT | `path_segment` | 100 | class_path, resource_path | 80 |
| `module_high` | HIGH | `token_ngram` | 40 | string_constant, class_path, mixin_config, module_registry | 197 |
| `module_contextual` | CONTEXTUAL | `token_ngram` | 10 (min 2 farklı) | string_constant, class_path | 118 |
| `common_word` | COMMON | `exact_constant` | 5 (min 3 farklı) | string_constant | 29 |
| `restricted_mod` | POLICY | `token_ngram` | 0 (politika) | mod_id, jar_name, manifest | 62 |
| `cluster_term` | CLUSTER | `exact_constant` | 0 (küme kuralı) | string_constant | 33 |
| `domain_cheat` | DOMAIN | `host_suffix` | 60 | browser_history, zone_identifier, string_constant_url, dns_cache | 91 |
| `domain_forum` | DOMAIN | `host_suffix` | 5 (cap 10) | (aynı) | 12 |
| `domain_alt` | DOMAIN | `host_suffix` | 15 | (aynı) | 4 |
| `domain_tool` | DOMAIN | `host_suffix` | 15 | (aynı) | 4 |
| `origin_trusted` | ORIGIN | `host_suffix` | −20 (yalnızca origin skoru) | zone_identifier | 50 |
| `origin_standard` | ORIGIN | `host_suffix` | 0 | **network_destination** | 23 |
| `origin_suspicious` | ORIGIN | `host_suffix` | 20 (cap 40) | zone_identifier, string_constant_url | 34 |
| `origin_weak` | ORIGIN | `host_suffix` | 5 (cap 10) | zone_identifier | 19 |
| `origin_quarantine` | ORIGIN | `host_suffix` | 0 (status=quarantine) | zone_identifier | 5 |
| `obfuscator_marker` | MARKER | `token_exact` | 3 (cap 9) | manifest, resource_path, class_path_prefix | 35 |
| `api_jvm` | API | `api_ref` | şiddet (cap 30) | class_constant_pool | 36 |
| `api_native` | API | `symbol_aw` | şiddet (cap 30) | pe_imports, elf_dynsym, exported_symbols | 41 |
| `malware_marker` | MALWARE | `literal_ci` | şiddet | string_constant, resource, script_text | 85 |
| `anti_forensic_cmd` | MALWARE | `literal_ci` | şiddet | string_constant, script_text, cmdline, shell_history | 16 |
| `jvm_arg` | LAUNCH | `arg_prefix` | şiddet | process_cmdline, launcher_profile, jvm_args | 19 |
| `manifest_attr` | LAUNCH | `attr_name` | şiddet | manifest | 7 |
| `macro_process` | TOOL | `process_exact` | 30 | running_processes, prefetch, amcache, installed_programs | 44 |
| `hardware_app` | TOOL | `process_exact` | 0 (yalnızca bilgi) | running_processes, installed_programs | 17 |
| `injector_tool` | TOOL | `token_ngram` | 80 | process_name, file_name, prefetch, amcache, jar_name | 7 |
| `memory_tool` | TOOL | `token_ngram` | 40 | process_name, file_name, prefetch, amcache | 2 |
| `re_tool` | TOOL | `token_ngram` | 3 (cap 6) | process_name, file_name, prefetch, amcache | 12 |
| `remote_access_tool` | TOOL | `token_ngram` | 0 (yalnızca bilgi) | process_name, file_name, prefetch, amcache, installed_programs | 12 |
| `anti_forensic_tool` | TOOL | `token_ngram` | 20 | process_name, file_name, prefetch, amcache | 7 |
| `vulnerable_driver` | TOOL | `file_exact` | 20 | file_name, service_name, loaded_drivers | 7 |
| `pe_section` | PACKER | `section_exact` | 8 | pe_section_names | 17 |
| `dotnet_obfuscator` | PACKER | `literal_ci` | 3 (cap 9) | pe_strings, dotnet_metadata | 9 |
| `usb_vid` | HARDWARE | `vid_exact` | 3 | usb_enum | 6 |
| `resourcepack_shader` | RESOURCEPACK | `path_prefix` | 15 | resourcepack_path | 1 |
| `javaw_expected_module` | ALLOW | `module_exact` | 0 (izin listesi) | javaw_modules | 22 |
| `javaw_benign_injected_module` | ALLOW | `module_exact` | 0 (izin listesi) | javaw_modules | 8 |
| `javaw_agent_module` | LAUNCH | `module_exact` | şiddet | javaw_modules | 3 |

`scope` bir **zorunluluktur**: bir kayıt yalnızca kapsamındaki bağlamdan gelen girdiyle eşleştirilir. Örn. `origin_standard` yalnızca ağ hedeflerinde (bir indirmenin kaynağı olarak asla güven sağlamaz); `common_word` yalnızca string sabitinin **tamamı** olarak; `wdl` yalnızca `mod_id` olarak.

### 3.1 Eşleştirme kipleri

| kip | tanım |
|---|---|
| `token_ngram` | §2.3. |
| `token_exact` | Referans uygulamada `token_ngram` ile aynı (token sınırlı). Kısa belirteçler (`smok`, `zkm`, `jnic`) için alt dizge **yasak** olduğunu vurgular. |
| `exact_constant` | `canon(string_sabiti) == canon(value)`; sabit ≤ 64 karakter. |
| `path_segment` | §2.4. |
| `path_prefix` | Normalleştirilmiş yol `value` ile başlar. |
| `host_suffix`, `label_prefix` | §2.5. |
| `literal_ci` | Küçük harfe çevrilmiş metin `value` alt dizgesini içerir. (Bu türlerin değerleri uzun/ayırt edici dizelerdir; kısa jenerik dize eklemeyin.) |
| `arg_prefix` | Küçük harfli argüman `value` ile başlar. **Aynı argümanda en uzun önek kazanır** (`-agentlib:jdwp=…` → `-agentlib:jdwp`, `-agentlib:` değil; `-Xbootclasspath/a:` → `/a:` kaydı). |
| `attr_name` | MANIFEST öznitelik adı (büyük/küçük harf duyarsız) `value`'ya eşit. |
| `api_ref` | Sabit havuzu referansı küçük harfle: `ref == value` veya `ref` `value + "."` ile başlar (sınıf kaydı tüm üyeleri kapsar); sahibi olmayan değerlerde (`defineanonymousclass`) `ref` `"." + value` ile biter. |
| `symbol_aw` | Sembol küçük harf; `__imp_` ve baştaki `_` ile `@N` soneki atılır; `sym == v`, `v+"a"` veya `v+"w"`. `CreateProcessExW` ≠ `CreateProcess`. Kayıtta `match:"literal_ci"` varsa (`jvmti`, `imgui`, `minhook`, `uinput`) alt dizge. |
| `process_exact` | `.exe/.com/.bat/.cmd` atılmış küçük harfli süreç adı `value`'ya eşit. |
| `file_exact`, `section_exact`, `vid_exact`, `module_exact` | Küçük harfli tam eşitlik. |

---

## 4. Eşleştirme boru hattı (sıra önemlidir)

1. **Bilinen-iyi hash** (`verified:true`: Modrinth `GET /v2/version_file/{sha1|sha512}` veya CurseForge parmak izi ile doğrulanmış): isim/API puanlaması **atlanır**, sonuç `CLEAN` + not. **Önce kendi bilinen-kötü hash listenizi çalıştırın** (v3.0 veritabanı hash listesi içermez; bu sizin verinizdir); bilinen-kötü her zaman bilinen-iyiden önce gelir. Authenticode ile imzalı ikili, yayıncısı `lists.trusted_publishers` içindeyse (`microsoft`, `oracle`, `eclipse foundation`, `azul`, `bellsoft`) yalnızca **native sembol** (`api_native`) kontrolü atlanır; isim eşleşmeleri atlanmaz.
2. **Girdi toplama:** her metin bir `scope` etiketiyle toplanır (`jar_name`, `mod_id`, `class_path`, `resource_path`, `string_constant`, `manifest`, `process_name`, …). Bir kaydın `scope` listesinde olmayan etiket ona **gösterilmez**.
3. **`lists.exceptions` maskeleme — eşleşmeden ÖNCE.** Maske yolu hem `/` hem `.` biçiminde metinden silinir (`net/wurstclient/zoom/` → WI Zoom). Maskeden sonra boş kalan metin eşleşmez. **Arama büyük/küçük harfe duyarsızdır ama kalan metin orijinal harf büyüklüğünü korur** — küçük harfe çevrilmiş metne tokenizasyon uygulanırsa `KillAuraModule` camelCase sınırını kaybeder ve `killaura` kaydı kaçar (JS referansında bulunup düzeltilen hata; 3 test vektörü kapsar).
4. **İsim katmanları:** `token_ngram`, `exact_constant`, `path_segment`, `path_prefix`, `literal_ci`.
5. **API sembolleri:** `api_jvm`, `api_native`. `lists.legit_prefixes` ile başlayan sınıfların `api_jvm` referansları (`org/objectweb/asm/` içindeki `defineClass` gibi) **yalnızca jar kimliği doğrulanmışsa** sayılmaz. *Kimlik doğrulanmış* = bilinen-iyi hash, **veya** bildirilen `mod_id` `lists.identity_map`'te bir kimlikle eşleşiyor ve o kimliğin `tokens` öğelerinden en az biri (paket/yazar) jar'da gerçekten var. Kimlik doğrulanamıyorsa **muafiyet düşer** (referanslar normal sayılır) ve muafiyetin saklayacağı bir **HIGH/CRITICAL** API varsa `legit_prefix_misuse` (MEDIUM) kuralı tetiklenir (shade/taklit göstergesi). Muafiyet yalnızca API kayıtları içindir; isim eşleşmelerini hiçbir durumda etkilemez.
6. **Başlatma:** `jvm_arg` (en uzun önek), `manifest_attr`, `javaw_agent_module`; `javaw_expected_module` + `javaw_benign_injected_module` dışındaki **imzasız** modül → `javaw_unknown_module` bulgusu (HIGH ağırlığı).
7. **Origin / domain:** her URL için *tek* sınıf seçilir — eşleşen en **uzun** kayıt kazanır; eşitlikte öncelik `domain_cheat > domain_forum > domain_alt > domain_tool > origin_suspicious > origin_weak > origin_trusted`; **`domain_cheat` eşleşmesi her zaman kazanır**. `origin_trusted` seçilirse o URL puan üretmez. **Güvenilir kaynak isim isabetlerini asla düşürmez** (`Anubis-Client.jar` Modrinth'ten bile gelse STRICT isabetidir).
8. **Kurallar** (§6), sonra **puanlama** (§5), sonra **politika** (§7).

---

## 5. Puanlama

`scoring` bölümü sayıları taşır; **hepsi başlangıç değeridir, gerçek örnekle kalibre edilmemiştir.**

| öğe | değer |
|---|---|
| şiddet ağırlıkları | LOW 2 · MEDIUM 8 · HIGH 25 · CRITICAL 60 |
| kural ağırlıkları | MEDIUM 15 · HIGH 50 · CRITICAL 100 |
| politika bayrağı | 40 (`policyFlagWeight`) |
| karar eşikleri | ≥100 `EVIDENCE` · ≥40 `REVIEW` · ≥10 `NOTE` · diğer `CLEAN` |

- **Sayım:** puan *farklı kayıt* başınadır (`type:value`); aynı kaydın birden çok yerde geçmesi tekrar saymaz.
- **`module_contextual`:** aynı hedefte **en az 2 bağımsız isabet** gerekir; sayıma contextual kayıtlar ile etkin STRICT/HIGH/`api_jvm`/`api_native` isabetleri birlikte girer (v2.1 kuralı). Eşik sağlanmazsa puan 0, `shadow` olarak loglanır.
- **`common_word`:** yalnızca **≥3 farklı** terim **VE** `common_word` dışında en az bir **ağırlığı sıfırdan büyük** bulgu (kayıt veya kural) varsa 5'er puan; aksi hâlde 0.
- **`corroborated`:** `corroborated:true` kayıtlar (`getaccesstoken`, `session.getsessionid`, `JNI_OnLoad`) tek başına puan almaz; ağırlıklı, corroborated olmayan başka bir isabet ya da ağırlıklı bir kural varsa sayılır. (Kural referansları etkilenmez: `stealer_exfil` yine `tag:target` ile çalışır.)
- **`cap`:** türün toplamı `cap`'i aşamaz (`api_jvm` 30, `api_native` 30, `obfuscator_marker` 9, …).
- **STRICT çarpımı:** aynı yolda birden çok STRICT kaydı (`net/ccbluex/liquidbounce/…` → `ccbluex` + `liquidbounce` + `net/ccbluex/`) puanı toplar (300); karar zaten `EVIDENCE`. Raporda tek satıra indirmek isterseniz bu sunum kararıdır, eşleştirme sözleşmesi değil.
- **Aday (`candidate`) kayıt/kural:** ağırlık 0; `shadow` listesine yazılır.
- Her bulgu **kanıt** taşımalıdır (hangi girdi, hangi metin). Kanıtsız bulgu raporlamayın.

---

## 6. Kurallar (`rules`)

Her kural `{id, sev, conf, status, check, d, all?, args?}`. Ağırlık `ruleWeights[sev]`; aday kurallar ağırlık 0 ve yalnızca `shadow`.

### 6.1 `check: "refs_all"` (kombinasyon)
`all` bir **CNF**'dir: iç dizilerin (yan tümce) **her birinde en az bir** referans doğru olmalı. Referans dili:

| ref | doğru olması |
|---|---|
| `rec:<tür>:<değer>` | O kayıt eşleşti (etkin kural → etkin kayıt; aday kural → aday dâhil). |
| `type:<tür>` | O türden herhangi bir kayıt eşleşti. |
| `tag:<etiket>` | Eşleşen bir kayıtta o etiket var. |
| `fact:<ad>` | Motor bu olguyu sağladı. Tanımlı olgular: **`unsigned_binary`** (dosya Authenticode ile imzasız/geçersiz), **`ran_within_24h`** (süreç/izleme kanıtı son 24 saatte çalıştığını gösteriyor). |
| `cluster:<ad>` | O kümeden en az bir terim eşleşti. |

Örnek: `injector_dll` = `OpenProcess` ∧ `VirtualAllocEx` ∧ `WriteProcessMemory` ∧ (`CreateRemoteThread` ∨ `NtCreateThreadEx`).

> `jvm_command_exec` yalnızca **HIGH/CRITICAL** `exec` etiketli işaretlerle çalışır (`powershell -enc`, `certutil -urlcache`, `bitsadmin`, …). `cmd.exe /c` ve `FromBase64String` (MEDIUM) bu etiketi **taşımaz**; çünkü meşru kodda yaygındır ve CRITICAL kuralı tetiklememelidir.

### 6.2 Diğer `check` türleri (anomali / yapısal)

| check | `args` | tetik |
|---|---|---|
| `cluster_min` | `{cluster, min}` | O kümeden ≥ `min` **farklı** terim, `exact_constant` olarak. |
| `identity_mismatch_and_tier` | `{tiers}` | Hedefin `mod_id`'si `lists.identity_map`'te bir kimlikle eşleşiyor **ama** o kimliğin hiçbir `tokens` öğesi sınıf yollarında/manifestte/yazarlarda yok **VE** `tiers` katmanlarından (STRICT/HIGH) bir isabet var. |
| `exempt_api_misuse` | `{minSev:"HIGH"}` | `legit_prefixes` altındaki bir sınıf, **kimliği doğrulanamayan** jar'da `minSev` ve üstü bir `api_jvm` referansı kullanıyor (§4 adım 5). |
| `class_under_prefix` | `{prefix:"java/"}` | Jar'da `java/` altında `.class` (JVM bu paketi yasaklar). |
| `resource_magic` | `{magicHex, excludeExt}` | `.class` olmayan girdi `CAFEBABE` ile başlıyor. |
| `manifest_attr_any` | `{attrs}` | MANIFEST'te `premain-class` / `agent-class` / `launcher-agent-class`. |
| `nested_jar_outside` | `{allowedPrefixes}` | `.jar` girdisi `META-INF/jars/` (Fabric) ve `META-INF/jarjar/` (NeoForge/Forge) dışında. |
| `embedded_binary` | `{ext}` | Jar'da bu uzantılı girdi (`.dll .so .dylib .node` / `.exe .bat .cmd .ps1 .vbs .scr .msi`). |
| `path_traversal` | — | Girdi adında `../`, `/` ile başlama, sürücü harfi veya `\`. |
| `duplicate_entries` | — | Aynı ada sahip birden çok zip girdisi (tarayıcıyı yanıltma). **Motorunuz zip'i, aynı adlı girdileri koruyan bir okuyucuyla açmalı** (çoğu kütüphane sonuncuyu bırakıp ötekini gizler). |
| `file_magic_mismatch` | — | Uzantı ↔ ilk baytlar uyuşmuyor (`.jar/.zip`=PK, `.png`=89504E47, `.dll/.exe`=MZ, `.class`=CAFEBABE, `.jpg`=FFD8FF). |
| `mods_folder_nonjar` | `{allowedExt}` | `mods/` içinde izinli uzantılar dışında dosya. |
| `path_category_count` | `{parents, children, min}` | `modules/combat`, `modules/movement`, `modules/render`… düzeninden ≥ `min` farklı kategori. |
| `class_name_cluster` | `{names, min}` | `BooleanSetting`, `NumberSetting`, `ModeSetting`… gibi ≥ `min` farklı sınıf adı (kanonik, `$` sonrası atılır). |

Yapısal parmak izleri (`module_category_packages`, `setting_class_cluster`, `event_class_cluster`) ve üç küme kuralı **aday**dır: yeniden adlandırmaya dayanıklıdırlar ama meşru kütüphanelerde yanlış-pozitif verebilirler; önce gölgede ölçün.

---

## 7. Politika (`policy`)

`RESTRICTED` kayıtlar (`freecam`, `fullbright`, `wdl`, `litematicaprinter`, …) cheat **değildir**; sunucu kuralına bağlıdır. `restricted_mod.group` bir `policy.groups` anahtarıdır. Seçili **profil** (`strict_competitive`, `survival_smp`, `anarchy_creative`) her grubu `flag` / `info` olarak sınıflar:

- `flag` → `policyFlagWeight` (40) puan, `REVIEW` düzeyi.
- `info` → rapora yazılır, puan 0.
- profil seçilmemiş → `unprofiled`: raporlanır, puan 0.

`policy.always_on`: STRICT, HIGH, CONTEXTUAL (kombinasyonla), MALWARE ve kurallar her profilde etkindir; profil yalnızca RESTRICTED kararını değiştirir. Profillerin içeriği **taslaktır**; sunucu kurallarınıza göre düzenleyin.

---

## 8. Motorun sağlaması gereken girdiler

Referans eşleştirici bu hedef nesnesini alır; kendi motorunuzun alan adları farklı olabilir ama **anlamlar** aynı olmalı:

| alan | nasıl üretilir |
|---|---|
| `fileName`, `verified`, `signedPublisher` | Dosya adı; bilinen-iyi hash sonucu; Authenticode yayıncı adı (imzasız/geçersizse boş). |
| `modIds` | `fabric.mod.json` `id`, `quilt.mod.json`, `META-INF/mods.toml`/`neoforge.mods.toml` `modId`, `mcmod.info`. |
| `classPaths`, `resourcePaths`, `entries[{name,magicHex}]` | Zip girdi adları (`.class` uzantısız sınıf yolu, `/` ayraçlı) ve her girdinin ilk baytları. |
| `strings`, `classes[{path,apiRefs,strings}]`, `apiRefs` | `.class` **sabit havuzundan**: `CONSTANT_Utf8` dizeleri ve `Methodref/Fieldref/Class` → `owner/Class.member`. Dizeleri sınıf bazında tutun (LEGIT_JAVA_PREFIXES muafiyeti sınıf başınadır). |
| `manifest` | `META-INF/MANIFEST.MF` ana bölümü (öznitelik adı → değer). |
| `imports`, `exports`, `sections`, `peStrings` | PE içe/dışa aktarım tablosu, bölüm adları, `.NET` meta verisi/dizeleri; ELF `dynsym`. |
| `urls[{url,source}]` | `Zone.Identifier` `HostUrl`/`ReferrerUrl`, tarayıcı geçmişi, DNS önbelleği; `source` = `zone_identifier`/`browser_history`/`dns_cache`/`string_constant_url`. |
| `connections[{host}]` | Canlı ağ hedefleri (`network_destination`). |
| `processes[{name,ranWithin24h}]`, `jvmArgs`, `cmdlines` | Çalışan süreçler, Prefetch/Amcache/BAM; `javaw` komut satırı; başlatıcı profilindeki `javaArgs`. |
| `javawModules[{name,signed}]` | `javaw.exe` yüklü modül listesi + Authenticode. |
| `drivers`, `usbVids`, `modsDir`, `facts` | Yüklü sürücüler; `USB\VID_xxxx` kayıtları; `mods/` dizin listesi; `unsigned_binary`, `ran_within_24h`. |

---

## 9. Adli bilişim kontrolleri (`forensic_checks`)

20 kontrol **motor düzeyindedir** (veri kaynağı işletim sistemi); referans eşleştirici yalnızca `javaw_unknown_module`'ü uygular. Her kontrol `{id, kind, target, violation, sev, conf, d}` taşır; `sev` → `severityWeights`. `conf: medium` olanlar (9 adet) **önce gölge modda** çalıştırılmalıdır: bazıları yönetici yetkisi ister (Defender istisnaları, USN günlüğü), bazıları sürüme bağlıdır (`PcaAppLaunchDic.txt` yalnızca Windows 11 22H2+), bazıları meşru kullanıcıda da görülür (SysMain kapatma, geri dönüşüm kutusu boşaltma).

Okuma yapılamadığında (yetki yok, kaynak yok) sonuç **"kontrol edilemedi"** olmalıdır, "temiz" değil.

| kimlik | tür | şiddet | güven | açıklama |
|---|---|---|---|---|
| `svc_sysmain` | service | MEDIUM | high | Prefetch kaydı yok; oyuncular performans için kapatabilir, bağlama bak |
| `svc_pcasvc` | service | MEDIUM | high | Program Compatibility Assistant: çalıştırma izi tutar |
| `svc_dps` | service | MEDIUM | high | Diagnostic Policy Service |
| `svc_eventlog` | service | HIGH | high | Olay günlüğü kapalı |
| `evt_security_cleared` | eventlog | HIGH | high | Denetim günlüğü temizlendi (olay 1102) |
| `evt_system_cleared` | eventlog | HIGH | high | Sistem günlüğü temizlendi (olay 104) |
| `evt_time_changed` | eventlog | MEDIUM | high | Sistem saati değiştirilmiş (4616; sistem süreci hariç) |
| `defender_realtime_off` | eventlog | LOW | medium | Gerçek zamanlı koruma kapatılmış (5001) |
| `defender_exclusion_game_path` | registry | HIGH | medium | Defender istisnası oyun/mod klasörünü kapsıyor |
| `usn_journal_reset` | ntfs | MEDIUM | medium | USN günlüğü sıfırlanmış olabilir |
| `prefetch_missing_or_stale` | dir | MEDIUM | high | Prefetch dosyaları silinmiş olabilir |
| `recycle_bin_recent_empty` | dir | LOW | medium | Geri dönüşüm kutusu yakın zamanda boşaltılmış |
| `appcompat_pca` | file | HIGH | medium | Windows 11 22H2+: son çalıştırılan uygulamalar; imza tablolarıyla eşle |
| `amcache_shimcache_bam` | registry | HIGH | high | Çalıştırma kanıtı: `injector_tool`, `macro_process`, `anti_forensic_tool`, `memory_tool` eşleşmeleri |
| `mc_loaded_vs_present` | minecraft | HIGH | medium | Son oturumda yüklenen mod şu an klasörde yok |
| `fabric_processed_orphans` | minecraft | MEDIUM | medium | Fabric önbelleğinde kaynağı silinmiş mod izi |
| `launcher_profile_jvm_args` | minecraft | HIGH | high | Başlatıcı profilinde agent/enjeksiyon argümanları (`jvm_arg` kayıtlarıyla) |
| `javaw_unknown_module` | process_modules | HIGH | high | javaw içinde imzasız/izin listesinde olmayan modül |
| `loaded_vulnerable_driver` | drivers | MEDIUM | medium | Çekirdek cheat'lerin kötüye kullandığı sürücü (meşru yazılımlar da kullanır) |
| `usb_microcontroller_history` | registry | LOW | medium | Mikrodenetleyici HID geçmişi (hobi kullanımı yaygın) |

`lists.scan_roots`: tarama köklerinin **varsayılan** yolları (10 başlatıcı). Taşınabilir kurulumlar (MultiMC) ve özel dizinler kullanıcıya göre değişir; ek kök kullanıcıdan alınmalıdır.

`lists.xray_hide` / `lists.xray_ore` / `lists.xray_policy`: texture pack analizi için. **Dosya adı varlığı tek başına delil değildir** (her pakette `stone.png` vardır). Anlamlı sinyal: dolgu dokularının ≥3'ünde alfa ≈ 0 iken cevher dokuları opak; ya da blok modelleri boş/şeffaf modele yönlendirilmiş. PNG alfa analizi motorun işidir; eşikler öneridir.

---

## 10. Uyumluluk testi

```powershell
node tools/validate.js          # yapısal + anlamsal doğrulama (tier ayrıklığı, kanonik biçim, kural referansları, sayımlar, v2.1 kapsam kaybı)
node tools/schema_check.js      # JSON Schema alt kümesi ile yapı denetimi
node tools/run_tests.js         # 12 birim + 141 vektör (15'i yasal-korpus) + 1441 gidiş-dönüş + 12 doğrulayıcı mutasyonu = 1606
node tools/gen_golden.js        # JS referansından tests/golden.json (1.602 vaka) üretir; DB veya refmatch.js değişince yeniden çalıştırın
node tools/gen_fuzz.js 4000 1 out.json   # tohumlu rastgele fark testi fixture'ı (adet, tohum, çıktı)
node build/build_v3.js          # JSON ve döküm yeniden üretimi (build/v2.1_source.txt + build/additions.js)
```

**Rust uyarlayıcı:** `rust/` (crate `craftlime-sig`) referans eşleştiricinin birebir portudur; `cd rust; cargo test` `tests/golden.json` içindeki 1.602 vakayı JS ile **birebir** karşılaştırır (karar, puan, isabet, bulgu, kural, gölge, politika, origin, not). `rust/README.md`: kullanım, motor verisi → `ScanTarget` eşlemesi, JS ile aynı kalmak için taklit edilen noktalar (UTF-16 uzunluk, JS boşluk kümesi, harf büyüklüğünü koruyan maske).

Kendi motorunuzu bağlamak için `tests/test_vectors.json` ve `tests/legit_corpus.json` içindeki her `{target, profile, expect}` kaydını motorunuza verin ve `expect` alanlarını (`verdict`, `score`, `hits`, `noHits`, `rules`, `noRules`, `shadow`, `policy`, `origin`…) karşılaştırın. `tools/run_tests.js` içindeki karşılaştırma mantığı örnektir. **Gidiş-dönüş testi** her kaydın kendi değeriyle eşleştiğini kanıtlar: motorunuz da aynısını geçmeli; geçmeyen bir kayıt "asla eşleşmeyen imza"dır.

## 11. Bilinen sınırlar (dürüst liste)

1. **Referans eşleştirici üretim tarayıcısı değildir.** Sınıf dosyası ayrıştırması, PE/ELF ayrıştırması, PNG analizi, Windows adli kontrolleri yoktur; girdiyi hazır alır.
2. **Testler sentetiktir.** Gerçek cheat/meşru jar örneği içermez (`legit_corpus.json` bellekten yazılmış tipik adlardır). Gerçek yanlış-pozitif oranı **bilinmiyor**.
3. **Ağırlıklar ve eşikler kalibre edilmemiştir.** `scoring` bölümü başlangıç değeridir.
4. **v3.0 eklemelerinin hiçbiri canlı örnekten doğrulanmadı.** Kaynak/ilk görülme/son doğrulama alanları bilerek yok (uydurulmadı). Orta güvenli eklemeler `candidate`'tır.
5. **`token_ngram` kısa imzalarda yalnızca token sınırıyla güvenlidir.** `bhop`, `stap`, `wtap` (≤4 karakter) için alt dizge kullanan her uygulama yanlış-pozitif üretir.
6. **`literal_ci` türleri alt dizge kullanır** (URL/komut dizeleri). Değerlerin uzun/ayırt edici kalması gerekir; kısa jenerik bir dize eklemek yanlış-pozitif üretir.
7. **`api_jvm` isabeti tek başına cheat göstermez.** `Robot`, `Runtime.exec`, `URLClassLoader` meşru modlarda da vardır; karar kombinasyon kurallarındadır.
8. **Yeniden adlandırılmış/obfuscate edilmiş cheat** isim imzalarından kaçar. Bunun için yapısal parmak izleri (aday) ve anomali kuralları vardır; tam çözüm değildir.
