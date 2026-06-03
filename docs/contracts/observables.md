# Contrato De Observables

Buckets vigentes:

- `domains`
- `urls`
- `endpoints`
- `ips`
- `secrets`

`api_endpoints` y `subdomains` son compatibilidad histórica de lectura; no se escriben en corridas nuevas.

## Raw

```text
script-results/observables/raw/<bucket>.jsonl
```

Raw conserva evidencia por ocurrencia: valor, ruta, línea, snippet, detector y metadata.

Campos opcionales de contexto operativo pueden aparecer en cualquier bucket:

- `config_group_id`: identificador estable del objeto, array o bloque de configuración donde se encontró el observable.
- `config_context`: formato, nombre y claves del bloque de configuración.
- `config_keys`: claves cercanas como `url`, `broker`, `api_key`, `cert`, `passphrase`.
- `auth_material_refs`: referencias a material de autenticación correlacionado en el mismo bloque.
- `usage_evidence`: señales determinísticas que explican por qué se priorizó.
- `environment_hint`: ambiente inferido por contexto (`prod`, `preprod`, `uat`, `demo`, etc.).
- `operational_correlation`: `true` cuando endpoint, dominio, URL o secreto aparece en una configuración estructurada con señal de red y autenticación.

## Cleaned

```text
script-results/observables/raw/domains_cleaned.jsonl
script-results/observables/raw/urls_cleaned.jsonl
script-results/observables/raw/endpoints_cleaned.jsonl
```

Cleaned mantiene señal priorizada después de limpieza determinista de ruido.
La limpieza es universal y no depende de Entel, Sagemcom ni de nombres de proveedor. Si un valor de cloud pública como `amazonaws.com`, `googleapis.com`, `appspot.com` o `storage.googleapis.com` tiene `operational_correlation=true`, no se descarta por reglas genéricas porque puede formar parte de provisioning, OTA, MQTT, upload o autenticación.

## Pre-AI

```text
script-results/observables/pre-ai/*.review.jsonl
script-results/observables/pre-ai/*.skipped.jsonl
script-results/observables/pre-ai/prefilter-summary.json
```

Solo los candidatos necesarios deben enviarse a IA.

## Endpoints

`endpoints` significa punto probable de comunicación cliente-servicio: HTTP/HTTPS, WebSocket, MQTT o rutas/tópicos operativos con contexto suficiente.

La extracción promueve endpoints por valor y contexto:

- URLs absolutas con esquemas `http`, `https`, `ws`, `wss`, `mqtt`, `mqtts`, `ssl` o `tcp`.
- Hosts o brokers definidos en claves de configuración como `host`, `server`, `broker`, `mq_url` o `endpoint`.
- Rutas relativas solo si tienen señal de request, cabeceras, `base_url`, `Host`, métodos HTTP o patrón operativo.
- Tópicos MQTT solo si hay contexto de `mqtt`, `broker`, `publish`, `subscribe`, `topic`, `mq_url`, `mq_port` o configuración equivalente.

Se rechazan como endpoints rutas internas y ruido de código como `/string`, `Network/Map`, `invoke-*`, namespaces Java/smali, rutas Android de recursos y paths de filesystem sin señal real de comunicación. Los descartes pueden quedar en `script-results/observables/raw/endpoints_rejected.jsonl`.

## Secretos

`secrets` incluye secretos por formato y por contexto. Además de detectores clásicos, se promueven asignaciones inline o referencias de archivo bajo claves como `api_key`, `client_secret`, `token`, `decrypt_key`, `cert_keystore_password`, `keystore_password`, `passphrase`, `p12`, `pem`, `jks`, `bks`, `key` y `ca_root`.

Cuando esos secretos aparecen en el mismo `config_group_id` que un endpoint, ambos quedan correlacionados para que la UI y la IA puedan reconstruir el flujo sin depender de nombres específicos de proveedor.
