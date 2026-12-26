# Classifier: result of each of the five training runs

Official VeReMi NextGen partitions, road map from separate traffic (7 AM). The runs differ only in the training seed.
Detection and false alarms are per vehicle, without Sybil identities. "Mean" gives the mean and the sample standard deviation (n - 1).
The numbers come from `classifier_highway.json` and `classifier_urban.json` (key `seeds`, field `runs`).

The classifier, the complete pipeline and the fusion ablation were run with all five seeds. The CaTch comparison, and the urban tests with the highway thresholds and the highway model, use seed 0 only.
Seed 0 has the highest detection rate of the five on both roads: clearly on the highway, by a small margin in the city.

## Alert threshold and number of trees

| Seed | Highway: threshold | Highway: trees | Urban: threshold | Urban: trees |
|---|---|---|---|---|
| 0 | 0.9949 | 98 | 0.9748 | 164 |
| 1 | 0.9964 | 98 | 0.9757 | 170 |
| 2 | 0.9966 | 97 | 0.9814 | 191 |
| 3 | 0.9971 | 110 | 0.9824 | 190 |
| 4 | 0.9954 | 91 | 0.9769 | 192 |

## Highway: All test vehicles, official labels

| Seed | Detected | False alarms | AUC | Sybil detected |
|---|---|---|---|---|
| 0 | 80.0 % | 0.61 % | 0.9590 | 77.7 % |
| 1 | 74.6 % | 0.44 % | 0.9593 | 38.3 % |
| 2 | 74.1 % | 0.48 % | 0.9593 | 43.8 % |
| 3 | 71.7 % | 0.65 % | 0.9573 | 34.4 % |
| 4 | 77.3 % | 0.66 % | 0.9594 | 52.4 % |
| **Mean** | 75.5 % ± 3.2 % | 0.57 % ± 0.10 % | 0.9589 ± 0.0009 | 49.3 % ± 17.2 % |

## Highway: Unseen vehicles, official labels

| Seed | Detected | False alarms | AUC | Sybil detected |
|---|---|---|---|---|
| 0 | 82.3 % | 1.39 % | 0.9579 | 77.7 % |
| 1 | 76.1 % | 1.01 % | 0.9577 | 38.3 % |
| 2 | 75.5 % | 1.08 % | 0.9580 | 43.8 % |
| 3 | 71.7 % | 1.47 % | 0.9546 | 34.4 % |
| 4 | 77.9 % | 1.51 % | 0.9576 | 52.4 % |
| **Mean** | 76.7 % ± 3.9 % | 1.29 % ± 0.23 % | 0.9572 ± 0.0014 | 49.3 % ± 17.2 % |

## Highway: All test vehicles, corrected labels

| Seed | Detected | False alarms | AUC | Sybil detected |
|---|---|---|---|---|
| 0 | 78.7 % | 0.60 % | 0.9579 | 77.7 % |
| 1 | 73.4 % | 0.43 % | 0.9582 | 38.3 % |
| 2 | 72.9 % | 0.46 % | 0.9578 | 43.8 % |
| 3 | 70.6 % | 0.63 % | 0.9559 | 34.4 % |
| 4 | 76.0 % | 0.65 % | 0.9584 | 52.4 % |
| **Mean** | 74.3 % ± 3.1 % | 0.55 % ± 0.10 % | 0.9576 ± 0.0010 | 49.3 % ± 17.2 % |

## Highway: Unseen vehicles, corrected labels

| Seed | Detected | False alarms | AUC | Sybil detected |
|---|---|---|---|---|
| 0 | 81.6 % | 1.36 % | 0.9553 | 77.7 % |
| 1 | 75.5 % | 0.97 % | 0.9557 | 38.3 % |
| 2 | 74.9 % | 1.05 % | 0.9553 | 43.8 % |
| 3 | 71.1 % | 1.43 % | 0.9524 | 34.4 % |
| 4 | 77.3 % | 1.47 % | 0.9556 | 52.4 % |
| **Mean** | 76.1 % ± 3.8 % | 1.26 % ± 0.23 % | 0.9548 ± 0.0014 | 49.3 % ± 17.2 % |

## Urban: All test vehicles, official labels

| Seed | Detected | False alarms | AUC | Sybil detected |
|---|---|---|---|---|
| 0 | 88.3 % | 2.10 % | 0.9576 | 98.9 % |
| 1 | 88.0 % | 2.21 % | 0.9578 | 98.9 % |
| 2 | 87.3 % | 1.80 % | 0.9580 | 98.6 % |
| 3 | 87.6 % | 1.46 % | 0.9593 | 98.6 % |
| 4 | 88.2 % | 2.16 % | 0.9579 | 98.7 % |
| **Mean** | 87.9 % ± 0.4 % | 1.95 % ± 0.31 % | 0.9581 ± 0.0007 | 98.7 % ± 0.2 % |

## Urban: Unseen vehicles, official labels

| Seed | Detected | False alarms | AUC | Sybil detected |
|---|---|---|---|---|
| 0 | 86.6 % | 2.21 % | 0.9518 | 98.9 % |
| 1 | 86.1 % | 2.41 % | 0.9521 | 98.9 % |
| 2 | 85.6 % | 2.03 % | 0.9510 | 98.6 % |
| 3 | 86.0 % | 1.60 % | 0.9536 | 98.6 % |
| 4 | 86.2 % | 2.52 % | 0.9522 | 98.7 % |
| **Mean** | 86.1 % ± 0.4 % | 2.15 % ± 0.36 % | 0.9521 ± 0.0009 | 98.7 % ± 0.2 % |

## Urban: All test vehicles, corrected labels

| Seed | Detected | False alarms | AUC | Sybil detected |
|---|---|---|---|---|
| 0 | 85.9 % | 2.05 % | 0.9523 | 98.9 % |
| 1 | 85.7 % | 2.15 % | 0.9524 | 98.9 % |
| 2 | 84.9 % | 1.75 % | 0.9519 | 98.6 % |
| 3 | 85.0 % | 1.45 % | 0.9530 | 98.6 % |
| 4 | 85.8 % | 2.12 % | 0.9514 | 98.7 % |
| **Mean** | 85.4 % ± 0.5 % | 1.90 % ± 0.30 % | 0.9522 ± 0.0006 | 98.7 % ± 0.2 % |

## Urban: Unseen vehicles, corrected labels

| Seed | Detected | False alarms | AUC | Sybil detected |
|---|---|---|---|---|
| 0 | 84.6 % | 2.15 % | 0.9469 | 98.9 % |
| 1 | 84.1 % | 2.34 % | 0.9468 | 98.9 % |
| 2 | 83.5 % | 1.97 % | 0.9456 | 98.6 % |
| 3 | 83.8 % | 1.58 % | 0.9476 | 98.6 % |
| 4 | 84.2 % | 2.46 % | 0.9463 | 98.7 % |
| **Mean** | 84.0 % ± 0.4 % | 2.10 % ± 0.35 % | 0.9466 ± 0.0008 | 98.7 % ± 0.2 % |

## Complete pipeline: all test vehicles, corrected labels

From `pipeline_seeds.json`. Urban runs use the urban thresholds.

| Seed | Highway: detected | Highway: revoked | Highway: honest alerted / revoked, of 476 | Urban: detected | Urban: revoked | Urban: honest alerted / revoked, of 1,019 |
|---|---|---|---|---|---|---|
| 0 | 86.4 % | 66.4 % | 35 / 0 | 88.4 % | 81.0 % | 117 / 12 |
| 1 | 83.3 % | 63.0 % | 33 / 1 | 87.9 % | 80.7 % | 111 / 14 |
| 2 | 83.9 % | 62.9 % | 34 / 1 | 87.3 % | 79.9 % | 107 / 11 |
| 3 | 82.2 % | 61.5 % | 34 / 0 | 87.8 % | 80.0 % | 103 / 12 |
| 4 | 84.8 % | 66.0 % | 34 / 1 | 88.1 % | 80.8 % | 108 / 16 |
| **Mean** | 84.1 ± 1.6 % | 64.0 ± 2.1 % | 34.0 / 0.6 | 87.9 ± 0.4 % | 80.5 ± 0.5 % | 109.2 / 13.0 |
