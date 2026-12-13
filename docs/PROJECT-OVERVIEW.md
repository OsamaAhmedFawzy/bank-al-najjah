# Bank Al-Najjah: Secure Bank Network With AI-Based Attack Detection

Technical summary of the graduation project report.

**Qena University, Faculty of Computer Science and Information Technology**
**Academic year 2025/2026**

| | |
| --- | --- |
| Supervisor | Dr. Basma Ahmed |
| Teaching assistant | Eng. Reda Mohamed |
| Team | Osama Ahmed Fawzy, Eslam Gamie Hamed, Taha Mansour Abd-elhaq, Eslam Faisal Jum'aa, Ahmed Al-Samman Fandi, Basil Jaballah Abu Al-Hajjaj, Hossam Mohammed Yousef |

This document describes what the team designed and built: the simulated bank
network, the FortiGate configuration, the AI detection module and the security
dashboard. It is written for someone reading the code, so it also marks the
places where the report describes a design or a requirement rather than a
measurement, and where this repository does not implement what the report
specifies.

---

## 1. The problem

A bank network carries customer data, transactions and inter-branch
communication. The threats the report names are IP spoofing, Denial of Service
(DoS), unauthorized intrusion and malware. A conventional firewall filters on
addresses, ports and protocols; it does not look at the shape of a flow. The
project therefore pairs a FortiGate next-generation firewall with a supervised
machine-learning module that inspects traffic behaviour and hands a verdict to
the firewall layer.

The work has two halves: a two-site bank network built in simulation, and an AI
module that classifies a traffic flow as normal or malicious.

---

## 2. The network

### 2.1 Tools

- **GNS3** for the topology: virtual routers, switches and the FortiGate.
- **VMware Workstation** for the machines that join the simulated network,
  including the Windows Server.
- **Visual Studio Code** as the editor for the employee login page
  (HTML, CSS, JavaScript).
- **FortiGate** firewall, firmware **v7.0.9**, deployed in **NAT mode** as the
  central security gateway and managed through its web GUI.

### 2.2 Sites and structure

Two buildings: a **Main Bank Building** and a **Branch Bank Building**.

- The **Main Bank Building** is the central site. It is connected to the
  internet through a primary router, which feeds a switch, which feeds the
  firewall. The firewall connects to a DMZ zone that hosts the main building's
  Windows Server, and to the building's multilayer core switch.
- The **Branch Bank Building** follows the same pattern, connected to the
  internet through two routers.
- The Main Building has **four floors**; the Branch Building has **three**.
  Every floor has a floor switch on the building's multilayer switch, and every
  floor is split into **two departments**, each with its own access switch.

The result is segmentation by building, floor and department, with redundant
routers, DMZ zones on both sites and one central security device.

### 2.3 Services

A Windows Server on each site provides the network services:

- **DHCP** with scopes matching the network segments, so clients in both
  buildings are addressed automatically.
- **DNS** with records for internal servers and services.

The network follows a client-server model, with one central device per building,
and the Cisco routers and switches are configured for addressing, default
gateways, routing and access control.

### 2.4 Addressing

All internal subnets are private, in `192.168.x.x`, and all of them sit behind
the firewall's `BaNk` (port2) interface, which acts as the Layer 3 gateway for
internal traffic:

| Subnet | Segment |
| --- | --- |
| `192.168.30.0/24` | Branch 1 - primary user network (employee workstations) |
| `192.168.40.0/24` | Branch 1 - secondary network segment |
| `192.168.10.0/24` | Branch 2 - primary network segment |
| `192.168.20.0/24` | Branch 2 - secondary network segment |

The firewall's management address is `192.168.30.2`, and its captive portal
listens on `192.168.30.2:1000`.

---

## 3. The FortiGate configuration

One FortiGate serves both buildings, so every inter-branch flow passes through
it and is subject to one set of policies. The areas below are the ones the
report documents with configuration steps and console screenshots.

### 3.1 Internet access control

Firewall policies under **Policy & Objects > Firewall Policy** control outbound
traffic from the internal interface (`BaNk` port2) to the WAN interface
(`wan` port1). The permitted services are HTTP (80), HTTPS (443), DNS (53) and
ICMP for diagnostics.

Every outbound policy has NAT enabled with **Use Outgoing Interface Address**,
SSL inspection set to the **certificate-inspection** profile, and logging set to
**All Sessions**. Two policies separate the traffic classes:
`Win_Server_to_Internet` for the server and `accessInternet` for employee
workstations, so different segments can be granted different rights.

### 3.2 Static routing between the branches

Static routes under **Network > Static Routes** define the path to each of the
four internal subnets through the `BaNk` (port2) interface. The default route
`0.0.0.0/0` points at the WAN interface with a dynamic gateway. Static routing
was chosen over OSPF or RIP because the topology is fixed and small.

A dedicated policy named `Routing` covers `BaNk` port2 → `BaNk` port2 traffic,
with the `timeOfWork` schedule, NAT enabled, certificate inspection and
all-session logging. During testing the dashboard reported **6 active routes: 3
static and 3 connected**.

### 3.3 Time-based scheduling policies

Three schedule objects under **Policy & Objects > Schedules**, all recurring
weekly:

| Schedule | Window | Used for |
| --- | --- | --- |
| `always` | 24/7 | policies that must never lapse, such as geo-blocking |
| `timeOfWork` | 20:00 to 11:00 the next day | `Routing` and internet access policies |
| `VPN_WORK` | 08:00 to 00:00 | SSL VPN access |

Attaching a schedule to a policy means the policy only permits traffic inside
that window, which limits after-hours access and bandwidth use without manual
intervention.

### 3.4 NAT

Source NAT (IP masquerading) is enabled on the outbound policies with **Use
Outgoing Interface Address**, so a workstation such as `192.168.30.100` leaves
the network with the firewall's WAN address and return traffic is matched
through the firewall's connection table. NAT is also enabled on the `Routing`
policy and on the SSL VPN access policy. The stated benefits are hidden internal
addressing, a single public address, and no inbound path to internal hosts.

### 3.5 Geo-blocking

A policy named `Deny_Country_from_network` runs on `wan` (port1) → `BaNk`
(port2). Its source is a geographic address group called `DenyCountry`, its
schedule is `always`, its service is ALL and its action is **DENY**, so inbound
traffic from the blocked countries is dropped regardless of port or protocol.
**Log Violation Traffic** is enabled on it, which produces the audit trail of
blocked attempts.

### 3.6 User authentication and SSL inspection

- **Captive portal.** An unauthenticated user's HTTP or HTTPS request is
  redirected to the firewall-hosted portal at `192.168.30.2:1000`. Users are
  created under **User & Authentication** and grouped (for example `CPUsers`);
  the group is referenced as the source in the internet access policy, so only
  authenticated members get out. The **Firewall Users** widget shows who is
  connected, from which address, for how long and how much traffic they used.
- **SSL inspection.** The `certificate-inspection` profile is applied to the
  relevant policies. It validates the certificate a server presents and blocks
  invalid, expired, self-signed or revoked ones. It does not decrypt payloads;
  full **deep-inspection** would need a trusted CA certificate installed on
  every client.

### 3.7 Logging and monitoring

- **Log Allowed Traffic** with **All Sessions** records the start and end of
  every permitted connection: source user and address, destination, ports, bytes
  and the matching policy ID.
- **Generate Logs when Session Starts** gives visibility into new connections
  without waiting for them to close.
- **Log Violation Traffic** is enabled on the geo-blocking policy.
- **Forward Traffic** logs under **Log & Report** hold the chronological record;
  the **Firewall Users** and **Network** dashboard widgets show live sessions and
  the routing table.

### 3.8 SSL VPN

SSL VPN gives employees remote access over HTTPS. The pieces:

- the virtual tunnel interface **`ssl.root`**;
- the address pool **`SSLVPN_TUNNEL_ADDR1`** that assigns virtual addresses to
  clients;
- the user group **`SSL_VPN_GROUP`** holding the accounts allowed to connect;
- the **`VPN_WORK`** schedule (08:00 to 00:00);
- the policy **`SSL_VPN_Access`** for `ssl.root` → `BaNk` (port2), source = the
  address pool and the user group, destination = all, action ACCEPT, with NAT
  and certificate inspection enabled.

Remote users therefore reach internal resources only inside the allowed hours,
through an encrypted tunnel.

### 3.9 Administrator access management

Two local administrator accounts under **System > Administrators**:

| Account | Profile | Purpose |
| --- | --- | --- |
| `admin` | `super_admin` | full configuration access, the senior security engineer |
| `net_operator` | `operator_network` | restricted operational access for monitoring, logs and diagnostics |

Both are **Local** accounts, stored on the device rather than in LDAP or RADIUS.
**Two-factor authentication is disabled on both**, and the report flags that as
a gap to close in production.

---

## 4. The AI module

### 4.1 Where it sits

The module is a detection layer beside the firewall. The report's workflow:

1. traffic moves between the bank's sites;
2. the flow's data is captured and passed to the AI module;
3. the model analyses the flow's features;
4. a verdict is produced for the firewall;
5. the firewall blocks the flow, or lets normal traffic through.

The module is specified as a requirements-and-design chapter: functional
requirements FR-AI-1 to FR-AI-7 (accept input, run the trained model, classify,
display results, show a confidence score, provide an interactive dashboard,
store previous analyses) and non-functional requirements covering accuracy,
performance, security, reliability, scalability and usability.

### 4.2 Features

Five numeric features per flow, plus the source address:

| Feature | Meaning | What a high value suggests |
| --- | --- | --- |
| `Packet_Count` | total packets in the flow | flooding, automated activity |
| `Avg_Packet_Size` | mean packet size | small packets, typical of a flood |
| `Flow_Duration` | duration of the flow | a very short flow suggests automation |
| `Req_Frequency` | requests generated per unit time | scanning, scripted attacks |
| `Payload_Entropy` | randomness inside the payload | repetitive payloads, manipulated data |
| `Source_IP` | source address | identity of the sender, not a model input |

### 4.3 Labels and models

Supervised learning on a labelled flow dataset. The labels are binary:

| Label | Meaning |
| --- | --- |
| `0` | Normal Traffic |
| `1` | Malicious Traffic (IP spoofing / DoS) |

Three classifiers are trained and compared: **Logistic Regression**,
**Random Forest** and **Gradient Boosting**. They are evaluated with accuracy,
ROC-AUC and cross-validation, and the best of the three is selected.

### 4.4 What this repository implements

`model/train_model.py` implements the training half: cleaning, the deliberate
degradation described in the README, a stratified split, the three models, the
metrics, the figures and a `predict_flow()` function shaped like the call a
firewall hook would make. `app/streamlit_app.py` implements the dashboard half.

There is **no firewall integration and no packet capture** in this repository.
The report's step 4 and 5 are specified, not built here.

---

## 5. The AI security dashboard

The dashboard is the operator interface. An administrator submits a source
address and the flow's features, and gets one of three states:

| State | Colour | Condition | What the operator sees |
| --- | --- | --- | --- |
| **Trusted Internal Network** | blue | the source address belongs to the bank's own subnets | trusted, no inspection required |
| **Normal Traffic** | green | the model reads the flow as ordinary traffic | low risk |
| **Attack Detected** | red | the model reads the flow as IP spoofing or DoS | recommends blocking the address immediately |

Alongside the state the dashboard shows a confidence score, a risk level,
subnet and zone information, traffic statistics and a scan history.

**The trust check is a rule, not a model class.** The abstract and sections 6.1
to 6.4 of the report describe traffic as falling into "three categories: normal,
trusted internal, malicious". The model itself has two outputs, `0` and `1` as
in section 7.2.3. The trusted state comes from testing `Source_IP` against the
internal subnets in section 2.4 above, before the model is called at all. The
implementation in `app/streamlit_app.py` follows that split, and so does the
README, so a reader does not mistake the module for a three-class classifier.

---

## 6. The dataset

The report describes a labelled dataset of network traffic records, one row per
session, with the features above and the binary label, used for training,
validation and testing. It does not document where the data came from, how it
was captured or how it was generated.

The files in `data/` hold 1,000 rows, 500 normal and 500 attack, with no missing
values and no duplicates. Each feature is drawn from a range that depends on the
label, and the two classes barely overlap, which is the shape synthetic traffic
data takes. Treat it as a teaching dataset. See `data/README.md` and the
"Honest numbers" section of the top-level README.

---

## 7. Results: claimed versus measured

- The report states **no accuracy figure**. Its non-functional requirement
  NFR-AI-1 asks for "a high classification accuracy" without a number.
- The metrics quoted in the top-level README come from running
  `model/train_model.py` on the data in `data/`, with the script's own noise and
  label-flip settings: 0.9200 / 0.9200 / 0.9100 test accuracy for Logistic
  Regression, Random Forest and Gradient Boosting.
- Those numbers are measured on deliberately degraded labels. With clean labels
  all three models reach 1.000, so the dataset is trivially separable and the
  accuracy is not a real-world detection rate.
- The report contains no measured network performance figures either: no
  throughput, latency or failover test results for the GNS3 topology.

---

## 8. Limitations the report states

1. **FortiGuard subscriptions gate the advanced services.** The project ran on
   the free `FGVMEV` evaluation license. Web filtering was studied but not
   implemented, because it needs a paid FortiGuard URL-categorisation
   subscription. AntiVirus scanning, IPS signatures and application control
   deep inspection were visible in the interface but depend on continuous
   signature updates. FortiGuard cloud sandbox and FortiGate Cloud logging were
   unavailable, and the isolated simulation had no outbound path to Fortinet's
   cloud.
2. **Two-factor authentication is disabled on both administrator accounts**, and
   the report recommends enabling it in production.

---

## 9. What this repository does not contain

| The report describes | This repository |
| --- | --- |
| GNS3 topologies, VMware machines, FortiGate configuration | No project files. The design lives in this document only. |
| Sending a verdict to the firewall and blocking automatically | No integration code. `predict_flow()` returns a label and a probability. |
| A labelled dataset of traffic records | Two CSVs with no documented provenance, which look generated. |
| An employee login page | A static HTML/CSS page in `web/` with no backend and no authentication logic. |
