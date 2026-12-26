# Road map from separate traffic (7 AM) against the map of the first official-split results

Old map: benign traffic of the test partition, never the vehicle's own. New map: another recording of the same roads.
Sybil identities excluded. +- is the standard deviation over training seeds.


## Coverage of the new map (benign 2 AM messages)

| Data | Partition | On the map | Usual direction |
| --- | --- | --- | --- |
| highway | Train | 99.7 % | 96.8 % |
| highway | Validation | 100.0 % | 97.8 % |
| highway | Test | 99.5 % | 96.3 % |
| urban | Train | 95.6 % | 83.7 % |
| urban | Validation | 95.1 % | 87.0 % |
| urban | Test | 98.6 % | 93.2 % |

## Classifier, vehicle level

| Data | Vehicles, labels | Map | Detected | False alarms | Sybil detected |
| --- | --- | --- | --- | --- | --- |
| highway | all test vehicles | old | 86.4 +- 0.8 % | 1.3 +- 0.4 % | 91.3 +- 1.7 % |
| highway | all test vehicles | new | 75.5 +- 3.2 % | 0.6 +- 0.1 % | 49.3 +- 17.2 % |
| highway | unseen test vehicles | old | 88.4 +- 1.1 % | 2.3 +- 1.0 % | 91.3 +- 1.7 % |
| highway | unseen test vehicles | new | 76.7 +- 3.9 % | 1.3 +- 0.2 % | 49.3 +- 17.2 % |
| highway | all corrected labels | old | 85.2 +- 0.8 % | 1.2 +- 0.4 % | 91.3 +- 1.7 % |
| highway | all corrected labels | new | 74.3 +- 3.1 % | 0.6 +- 0.1 % | 49.3 +- 17.2 % |
| highway | unseen corrected labels | old | 87.7 +- 1.1 % | 2.3 +- 1.0 % | 91.3 +- 1.7 % |
| highway | unseen corrected labels | new | 76.1 +- 3.8 % | 1.3 +- 0.2 % | 49.3 +- 17.2 % |
| urban | all test vehicles | old | 90.5 +- 0.2 % | 1.6 +- 0.2 % | 98.9 +- 0.0 % |
| urban | all test vehicles | new | 87.9 +- 0.4 % | 1.9 +- 0.3 % | 98.7 +- 0.2 % |
| urban | unseen test vehicles | old | 89.2 +- 0.3 % | 2.1 +- 0.2 % | 98.9 +- 0.0 % |
| urban | unseen test vehicles | new | 86.1 +- 0.4 % | 2.2 +- 0.4 % | 98.7 +- 0.2 % |
| urban | all corrected labels | old | 88.0 +- 0.3 % | 1.6 +- 0.2 % | 98.9 +- 0.0 % |
| urban | all corrected labels | new | 85.4 +- 0.5 % | 1.9 +- 0.3 % | 98.7 +- 0.2 % |
| urban | unseen corrected labels | old | 87.1 +- 0.4 % | 2.0 +- 0.2 % | 98.9 +- 0.0 % |
| urban | unseen corrected labels | new | 84.0 +- 0.4 % | 2.1 +- 0.3 % | 98.7 +- 0.2 % |

## Complete pipeline, corrected labels, all test vehicles

| Data | System | Detected | Revoked (95 % CI) | Honest alerted | Honest revoked |
| --- | --- | --- | --- | --- | --- |
| highway | old map | 88.3 % | 70.4 % (67.3-73.4) | 42/476 | 0/476 |
| highway | rules only, present thresholds | 67.1 % | 40.6 % (37.4-43.6) | 31/476 | 0/476 |
| highway | separate map | 86.4 % | 66.4 % (63.3-69.4) | 35/476 | 0/476 |
| urban | old map | 90.5 % | 83.7 % (82.1-85.3) | 105/1019 | 10/1019 |
| urban | rules only, present thresholds | 69.4 % | 52.2 % (50.3-54.1) | 78/1019 | 4/1019 |
| urban | separate map | 88.5 % | 81.1 % (79.5-82.6) | 119/1019 | 14/1019 |
| urban | separate map, urban thresholds | 88.4 % | 81.0 % (79.4-82.6) | 117/1019 | 12/1019 |
| urban | rules only, urban thresholds | 67.8 % | 51.5 % (49.6-53.4) | 75/1019 | 4/1019 |
| urban | separate map, highway model | 89.8 % | 80.1 % (78.4-81.8) | 158/1019 | 36/1019 |

## Fusion ablation, rules + ML

| Data | Policy | Map | Detected | Revoked | Honest revoked | Of these in the benign file |
| --- | --- | --- | --- | --- | --- | --- |
| highway | fusion | old | 88.3 % | 70.4 % | 0/476 | 0 |
| highway | fusion | new | 86.4 % | 66.4 % | 0/476 | 0 |
| highway | strong only | old | 86.5 % | 57.9 % | 0/476 | 0 |
| highway | strong only | new | 78.7 % | 50.9 % | 0/476 | 0 |
| highway | no weighting | old | 89.3 % | 70.9 % | 14/476 | 3 |
| highway | no weighting | new | 88.2 % | 67.1 % | 11/476 | 1 |
| highway | no fusion | old | 89.3 % | 85.8 % | 32/476 | 13 |
| highway | no fusion | new | 88.2 % | 83.8 % | 33/476 | 14 |
| urban | fusion | old | 90.5 % | 83.7 % | 10/1019 | 6 |
| urban | fusion | new | 88.4 % | 81.0 % | 12/1019 | 5 |
| urban | strong only | old | 87.9 % | 79.4 % | 0/1019 | 0 |
| urban | strong only | new | 85.9 % | 77.0 % | 0/1019 | 0 |
| urban | no weighting | old | 92.5 % | 84.8 % | 86/1019 | 19 |
| urban | no weighting | new | 90.5 % | 82.1 % | 95/1019 | 21 |
| urban | no fusion | old | 92.5 % | 89.5 % | 156/1019 | 57 |
| urban | no fusion | new | 90.5 % | 87.1 % | 164/1019 | 61 |

## Per attack, detected / revoked

| Attack | highway, old map | highway, new map | urban, old map | urban, new map |
| --- | --- | --- | --- | --- |
| accelerationMultiplication | 97.8 / 73.1 % | 92.5 / 68.8 % | 100.0 / 96.1 % | 100.0 / 96.1 % |
| constantPositionOffset | 78.9 / 45.3 % | 92.6 / 67.4 % | 92.1 / 78.8 % | 67.0 / 39.9 % |
| constantSpeedOffset | 100.0 / 82.1 % | 97.9 / 72.6 % | 99.5 / 96.6 % | 99.5 / 96.6 % |
| dataReplay | 100.0 / 82.1 % | 97.9 / 70.5 % | 100.0 / 96.1 % | 99.5 / 96.1 % |
| dosAttack | 100.0 / 93.7 % | 100.0 / 91.6 % | 100.0 / 97.0 % | 100.0 / 97.0 % |
| feignedBraking | 100.0 / 83.2 % | 97.9 / 82.1 % | 99.5 / 97.0 % | 99.5 / 97.0 % |
| positionMirroring | 72.6 / 36.8 % | 49.5 / 26.3 % | 96.1 / 89.7 % | 96.1 / 88.2 % |
| randomPositionOffset | 100.0 / 86.3 % | 100.0 / 83.2 % | 100.0 / 96.6 % | 100.0 / 96.6 % |
| randomSpeedOffset | 100.0 / 90.5 % | 100.0 / 90.5 % | 100.0 / 95.1 % | 100.0 / 95.1 % |
| reversedHeading | 100.0 / 94.7 % | 100.0 / 94.7 % | 100.0 / 98.5 % | 100.0 / 98.5 % |
| suddenConstantSpeed | 78.6 / 58.9 % | 80.4 / 53.6 % | 67.9 / 32.7 % | 66.7 / 35.8 % |
| suddenStop | 96.7 / 63.3 % | 92.2 / 33.3 % | 99.5 / 90.2 % | 97.9 / 90.2 % |
| timeDelayAttack | 8.4 / 0.0 % | 6.3 / 0.0 % | 8.4 / 0.5 % | 7.4 / 0.5 % |
| trafficCongestionSybil | 92.5 / 0.0 % | 77.7 / 0.0 % | 98.9 / 0.0 % | 98.9 / 0.0 % |
| zeroSpeedReport | 100.0 / 90.5 % | 100.0 / 88.4 % | 100.0 / 98.0 % | 100.0 / 98.0 % |

## Comparison with CaTch, F1 per message

| Data | Detector | Map | F1 | Mean F1 over attacks |
| --- | --- | --- | --- | --- |
| highway | CaTch | old | 0.462 | 0.405 |
| highway | CaTch, merged stream | old | 0.465 | 0.409 |
| highway | ours, vehicle threshold | old | 0.885 | 0.802 |
| highway | ours, F1 threshold from Validation | old | 0.915 | 0.841 |
| highway | CaTch | new | 0.462 | 0.405 |
| highway | CaTch, merged stream | new | 0.465 | 0.409 |
| highway | ours, vehicle threshold | new | 0.795 | 0.680 |
| highway | ours, F1 threshold from Validation | new | 0.923 | 0.853 |
| urban | CaTch | old | 0.491 | 0.427 |
| urban | CaTch, merged stream | old | 0.494 | 0.431 |
| urban | ours, vehicle threshold | old | 0.926 | 0.853 |
| urban | ours, F1 threshold from Validation | old | 0.942 | 0.883 |
| urban | CaTch | new | 0.491 | 0.427 |
| urban | CaTch, merged stream | new | 0.494 | 0.431 |
| urban | ours, vehicle threshold | new | 0.917 | 0.829 |
| urban | ours, F1 threshold from Validation | new | 0.937 | 0.872 |
