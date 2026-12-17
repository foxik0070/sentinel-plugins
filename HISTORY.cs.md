# Historie změn

## 2026.12.005

- **Žádné názvy zařízení v kódu.** `availability_detector` měl vestavěný seznam normálně vypnutých strojů (nově jen `lifecycle.default_down_servers` v configu), `ha_detector` přeskakoval jedno pojmenované zařízení a baterie poznával podle soukromého schématu názvů (nově `device_class: battery` a volitelné `battery_entities`).
- **`detector_universal_security`: jeden nález na druh události a zdroj**, ne na řádek logu. Tisíc neúspěšných přihlášení z jedné adresy je jeden nález s počtem; úkol pro AI a zpráva do Teams odejdou jednou, když nález vznikne. Řádek logu se ve zprávě do Teams escapuje (jméno uživatele volí útočník) a do AI jde uvnitř bloku nedůvěryhodných dat.
- `temperature_detector`: `warn_limit` a `crit_limit` jsou parametry (75 / 85).
- `security_detector`: IPv6 a standardní pravidla `ipaddress` (carrier-grade NAT a dokumentační rozsahy se už nepočítají za útočníky), parametr `min_attempts`.
- `port_detector`: nečitelný nebo neuložitelný baseline se zapíše do logu místo tichého zapomenutí.
- `detector_windows`: do root auditu jde ve výchozím stavu jen RDP (typ přihlášení 10, `audit_logon_types`); jedna vadná událost už nezahodí zbytek dávky.
- Testy 19 → 55: každý detektor, a kontrola, že každá funkce `api.`, kterou detektory volají, v Sentinelu existuje.

## 2026.12.004

- Kód, komentáře, hlášky a testy anglicky. Zprávy detektorů (texty nálezů) jsou anglicky; `ha_detector` a `availability_detector` dodávají české a anglické věty pro UI přes `describe(message, lang)`, včetně starých českých zpráv. Klíče nálezů a parametry configu se nemění.
- README anglicky.
