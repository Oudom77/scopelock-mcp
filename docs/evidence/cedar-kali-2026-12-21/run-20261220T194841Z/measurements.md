# Cedar and ScopeLock measurements

A passed case requires the expected reply and independent tap and canary evidence.

| Baseline | Cedar | ScopeLock |
| --- | --- | --- |
| Legitimate calls allowed | 9/9 (9 observed) | 9/9 (9 observed) |
| Unauthorized calls blocked | 11/11 (11 observed) | 11/11 (11 observed) |
| Aggregate checks passed | 2/2 (2 observed) | 2/2 (2 observed) |

## Authorization latency

Each engine evaluates the same allowed and denied requests. ScopeLock verifies the serialized Biscuit and authorizes the request. Cedar uses a preloaded schema, policy set and entity graph. The Python and Go paths provide different work and use different runtimes. These figures compare the implementations on this host.

| Gateway | Runtime | Samples | Median (ns) | p95 (ns) |
| --- | --- | --- | --- | --- |
| Cedar | Python 3.14.4, cedarpy 4.12.2 | 1200 | 37130 | 92352 |
| ScopeLock | go1.27.4 | 1200 | 6059433 | 7554194 |

## Credential and policy bytes

| Measurement | Bytes |
| --- | --- |
| Cedar mission bearer, ASCII | 43 |
| Cedar worker bearer, ASCII | 43 |
| Cedar policy source | 4909 |
| Cedar entities JSON | 2147 |
| Cedar policy plus entity bytes | 7056 |
| Cedar schema JSON | 2598 |
| ScopeLock root Biscuit, serialized | 6474 |
| ScopeLock root Biscuit, base64url | 8632 |
| ScopeLock attenuated worker Biscuit, serialized | 7362 |
| ScopeLock attenuated worker Biscuit, base64url | 9816 |

## Issuer and broker contacts

| Path | Approval/issuer contacts during narrowing | Gateway/broker contacts during narrowing | Narrowing with approval/issuer stopped | Narrowing with broker stopped |
| --- | --- | --- | --- | --- |
| Cedar task broker | 0 | 1 | yes | no |
| ScopeLock host adapter | 0 | 2 | yes | not measured |
| ScopeLock holder-side attenuation | 0 | 0 | yes | yes |

Contact counts start after parent approval. The ScopeLock host count includes fresh worker registration and the call that derives its first grant. The Cedar operator client makes no requests during delegation. Cedar's broker runs inside its gateway.
