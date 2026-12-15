# Perimeters from a GLPI inventory

`vigie glpi` turns a GLPI export into Vigie perimeters: **one perimeter per entity**
(typically one per customer) and **one component per product and version**, with the
identifiers Vigie needs to check versions (NVD CPE or product name) and the keywords
that catch vendor advisories before NVD.

It runs locally, from the `vigie` binary: the export never leaves your machine.

## Export from GLPI

Export the equipment list (network equipment, computers…) as **CSV** with at least
these columns, English or French labels:

| Column | Used for |
|---|---|
| `Entity` / `Entité` | the perimeter (required) |
| `Manufacturer` / `Fabricant` | picking the mapping rule (required) |
| `Model` / `Modèle` | the rule and the component label |
| `Operating System - Name` | the rule |
| `Operating System - Version` | the version checked against advisories |
| `Name`, `Location` | listed as comments, to know which devices are concerned |
| `Type` | available to rules |

`Serial number`, `IP Address` and `UUID` are ignored. UTF-8 (with or without BOM) and
Windows-1252 files are accepted.

## Generate the perimeters

```bash
vigie glpi assets export.csv -o perimeters.yaml -criticality high
```

For this row:

```
"19C-SW-R3-1";"Root entity > 026686_Client1";"Switch";"Aruba";"JL677A 6100 24G CL4 4SFP+ Swch";"Unknown";"PL.10.10.1040";…;"Paris";
```

the output is Helm values, ready for `helm upgrade -f`:

```yaml
config:
  assets:
    - name: Client1
      description: 'GLPI: Root entity > 026686_Client1'
      criticality: high
      components:
        # 19C-SW-R3-1, 19C-SW-R3-2 (Paris)
        - name: Aruba JL677A 6100 · AOS-CX 10.10.1040 (×2)
          product: arubaos-cx
          version: 10.10.1040
          keywords: [AOS-CX, ArubaOS-CX]
```

- The entity `Root entity > 026686_Client1` becomes the perimeter `Client1`: the root
  entity and the numeric code are dropped (`-keep-code` keeps the code).
  Sub-entities (`… > 026686_Client1 > Lyon`) are grouped with their customer;
  `-level 2` makes each sub-entity a perimeter instead.
- Devices with the same model and version are merged into one component (`×2`); their
  names and locations are kept as a comment.
- `PL.10.10.1040` becomes `10.10.1040`: `PL.` is the Aruba platform code, not part of
  the AOS-CX version.
- Devices no rule recognizes are listed as comments in their perimeter and on the
  terminal, to be completed by hand or with a rule. Entities without any recognized
  device are left out (an empty perimeter would always look "all clear").
- `-format config` writes `assets:` for a `vigie.yaml` instead of Helm values.

Check the result before applying it:

```bash
vigie glpi assets export.csv -format config -o check.yaml && vigie config check -config check.yaml
```

> Helm replaces lists rather than merging them: if you pass several values files
> that each define `config.assets`, only the last one counts. Keep hand-written
> perimeters in the same file as the generated ones.

## Mapping rules

`vigie glpi rules` prints the built-in rules: Aruba AOS-CX / ArubaOS-Switch / ArubaOS,
Cisco IOS XE / IOS / NX-OS / ASA / FTD, Fortinet FortiOS / FortiSwitch / FortiAP,
Palo Alto PAN-OS, Juniper Junos, MikroTik RouterOS, Sophos Firewall, Stormshield,
Synology DSM, VMware ESXi and Windows Server 2016-2025.

Add your own in a file passed with `-rules`; they are tried before the built-in ones,
first match wins:

```yaml
rules:
  - name: zyxel-usg
    match: {manufacturer: zyxel, model: '^usg'}    # regexes, case-insensitive
    product: usg_flex_100_firmware                  # or cpe: vendor:product
    label: ZLD
    keywords: [Zyxel USG]
    versionStrip: '^V'                              # "V5.37(ABUH.0)" -> 5.37(ABUH.0)
```

`match` fields: `type`, `manufacturer`, `model`, `os`, `version`. Set `noVersion: true`
when the product's versions cannot be compared with NVD (ESXi, Windows): the component
then matches every advisory on that product.

## Share an export without disclosing customers

```bash
vigie glpi anonymize export.csv -o anon.csv -map mapping.json
```

- Customers (entities), device names and locations become tokens (`ENT_00001`,
  `HOST_00001`, `LOC_00001`); serial numbers, IP addresses and UUIDs are blanked.
- Manufacturer, model, type and operating system are kept: they are what the
  conversion needs.
- `mapping.json` (created with `0600` permissions) is the only way back to the real
  names. Keep it private and don't share it with the anonymized file.

Whoever receives `anon.csv` can produce and fine-tune the perimeters; you then put the
real names back:

```bash
vigie glpi restore perimeters-anon.yaml -map mapping.json -o perimeters.yaml
```

Restoring a YAML file rewrites it value by value, so names with special characters
(`Client: Spécial #3`) stay correctly quoted. The result is identical to a direct
conversion of the original export.
