# Three-model serving and release checks

**Keep the ensemble in the offline lab.** The [paired public evaluation](public-apps.md#numeric-ensemble-compared-with-rules) found no change in blocked inputs. The model raised 3,120 advisory reviews on 5,361 benign examples. No application-specific promotion decision can be made from these samples.

## Separate serving from training

The default Dockerfile target serves the dashboard, proxy, scaler and all three model families. The offline trainer fits the bundled numeric classifiers from generated data. Before writing a bundle it checks all 406 rows against the native estimators. Export fails on individual probability differences above 0.00001, changed votes, changed labels or changed four-decimal ensemble scores. The local CPU trainer measured a maximum difference below 0.00000008. This check tests representation parity for the bundled models. It cannot guarantee equality on new inputs or support other model types.

The proxy accepts a bounded JSON tree document. Native training libraries and Python object loaders are absent from the serving image. The dashboard and drift baseline use the report inside the loaded bundle. The default Compose lab starts on rules with an empty volume. A legacy joblib volume requires retraining. Use the [Compose instructions](../README.md#run-locally) and keep a backup before replacing an existing model. Use only a trusted export. Pin its digest independently with `ML_BUNDLE_SHA256` and set `REQUIRE_ML=1` to require a model. A missing required export, digest mismatch or invalid tree fails startup. The separate [native Python lab](../README.md) still uses trusted joblib files.

## Image comparison

Trivy 0.77.0 inspected Linux ARM64 images with one local database dated 26 December 2026. Each inventory matched the image ID and the installed versions reported by the scanner. Sizes use decimal MB and exclude model volumes.

| Image | Revision | MB | OS packages | Python packages | High or critical findings |
| --- | --- | ---: | ---: | ---: | ---: |
| Previous full image | `92a0545` | 1,643 | 88 | 51 | 54 |
| Full serving image | `ce40208` | 195 | 38 | 29 | 0 |
| Offline trainer | `ce40208` | 429 | 40 | 9 | 1 |

The serving image had no package findings at any severity. The scanner warned that its support-date table did not include Alpine 3.25. Check the [distribution release table](https://alpinelinux.org/releases/) and repeat the [release checks](releases.md) on the actual platform and revision. Package scanning alone cannot certify the application.

The trainer failed the high-severity check. The database listed no fix. Do not publish it as a cleared release or expose it as a service. The disposable lab uses a separate, network-disabled process, hash-locked CPU wheels and synthetic data. Its sole persistent output is the model volume. It does not import prebuilt native models. CI tests the export and confirms both successful loading and rejection of an unexpected digest.

## Operational rehearsal

- Separate GitHub jobs produced and recovered a synthetic snapshot. The second runner verified eight tables, all 128 records and the next write. A customer backup repository has not been tested.
- An internal webhook declined the first alert. Both replicas retried and resolved. The first group arrived after 73.6 seconds, the retry after another 15.0 seconds, and resolution 15.0 seconds later. These are one local run's timings.
- A signed rules-only candidate passed the scan in a disposable staging rehearsal. A forced rejection restored both original replicas and HTTPS readiness. [Activation](releases.md#require-a-scan-before-activation) now requires a trusted signature and a fresh passing scan.
- [Upstream connection reuse](operations.md#connection-reuse-experiment) remains limited to the benchmark because the 24-client tail latency regressed in three of four comparisons.

Real identity-provider integration, actual on-call delivery, labeled customer traffic and an independent off-site backup drill remain open.
