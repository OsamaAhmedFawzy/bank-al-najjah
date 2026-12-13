# Data

| File | Rows | Labels |
| --- | --- | --- |
| `expanded_ip_spoofing_dataset.csv` | 1,000 | 500 normal (0), 500 attack (1) |
| `expanded_ip_spam_dataset.csv` | 1,000 | 500 normal (0), 500 attack (1) |

Columns:

| Column | Type | Notes |
| --- | --- | --- |
| `Source_IP` | string | Source address. An identifier, not a model feature. |
| `Packet_Count` | integer | Packets in the flow. |
| `Avg_Packet_Size` | integer | Mean packet size in bytes. |
| `Flow_Duration` | integer | Flow duration, milliseconds as stored. |
| `Req_Frequency` | float | Requests per unit time. |
| `Payload_Entropy` | float | Entropy of the payload. |
| `Label` | integer | `0` = normal traffic, `1` = malicious traffic (IP spoofing / DoS). Binary, as in report section 7.2.3. |

**The two files hold the same data.** The loaded values are identical row for
row; the files differ only in line endings (CRLF vs LF) and in trailing `.0`
formatting on some floats. `model/train_model.py` reads the spoofing file.

No missing values, no duplicate rows, 855 distinct `Source_IP` values. The data
has no documented source or capture method, and each feature is drawn from a
range that depends on the label, so treat it as a teaching dataset rather than a
sample of real bank traffic. The app's Trusted Internal state is a rule on
`Source_IP` against the bank subnets; it is not a third label.
