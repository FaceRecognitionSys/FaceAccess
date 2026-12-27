# Miniature gate architecture and shortlist

Step 83 proposes one lightweight, guarded tabletop demonstrator. Windows retains the camera, vision pipeline, consent, authentication and PostgreSQL. A controller for one tenant and one access point would supervise local sensing and movement. Physical dispatch, procurement, wiring and movement require separate approval. The model is unsuitable for a person-sized opening or life-safety service.

```mermaid
flowchart LR
    Camera[Windows UVC webcam] --> App[FaceAccess on Windows]
    App --> DB[(Access decisions and audit)]
    App --> Sim[Current simulator]
    App -. Future authenticated transport .-> Board[Candidate ESP32 controller]
    Sensors[Beam and independent end-position sensors] --> Board
    Board -. Future guarded position demand .-> Model[Lightweight tabletop barrier]
    USB[Windows USB logic power and diagnostics] --> Board
    Supply[Separate low-voltage actuator supply] --> Cutoff[Local physical cutoff]
    Cutoff -. Future actuator power .-> Model
    Release[Independent manual release or open bypass] --> Exit[Local egress]
```

## Recommended configuration

Reuse an existing documented ESP32 board if available. For a new shortlist, prefer an ESP32-WROOM-32 DevKitC-style board with enough exposed 3.3 V I/O to support the primary design and alternate motor inputs. It has a conventional USB-to-UART development path. An ESP32-C3 is the lower-cost fallback for a positional servo profile. Its exact board revision, USB interface, permitted programming pins and accessible I/O need supplier confirmation. Start with the free Espressif ESP-IDF Windows toolchain for a future controller evaluation. Arduino-ESP32 remains an option if the team can demonstrate equivalent transport, watchdog and recovery controls. The Windows host did not expose an attached COM-class device or discoverable ESP-IDF/Arduino CLI. Board enumeration, toolchain versions and flashing remain bench work. [DevKitC V4](https://docs.espressif.com/projects/esp-idf/en/v4.4.7/esp32/hw-reference/esp32/get-started-devkitc.html), [ESP32-C3 reference board](https://docs.espressif.com/projects/esp-dev-kits/en/latest/esp32c3/esp32-c3-devkitm-1/user_guide.html), [ESP-IDF Windows setup](https://docs.espressif.com/projects/esp-idf/en/latest/esp32c3/get-started/)

- **Actuator recommendation.** A positional SG90-class 9 g servo is the simpler candidate for an unloaded, lightweight demonstration arm. Require supplier confirmation of the exact voltage, travel, control input threshold and peak current. Measure travel and force on the later guarded bench and require a mechanically independent release. A continuous-rotation SG90 changes speed instead of commanding position and is unsuitable as a direct replacement. A small 6 V geared DC motor with a DRV8833-class driver offers independent control and feedback at the cost of more I/O and a measured motor-driver matching exercise. Verify actual stall current, driver package and module thermal limits before approving that alternative. [Positional servo listing](https://electroslab.com/products/servo-sg90-9g-120-degree), [Geared DC motor listing](https://sparklablb.com/product-6v-geared-dc-motor-861), [TI DRV8833 limits](https://www.ti.com/product/DRV8833)
- **Obstacle detection.** Prefer a short-range opposed IR break-beam pair with an open-collector receiver, a 3.3 V input interface and a monitored beam self-test. A reflective IR module is a local demonstrator substitute only after repeatability checks across dark/light objects and ambient lighting. Treat loss of the beam, sensor power, broken wire, or failed proof-of-clear as unknown or blocked. An inexpensive beam alone cannot diagnose every short, blind spot or stuck-clear fault. The safety design must verify those limits before any close function is enabled. [Example opposed IR pair](https://www.adafruit.com/product/2167), [Local reflective option](https://sparklablb.com/product-infrared-obstacles-avoidance-sensor-803)
- **Position feedback.** Plan independent open and closed SPDT end-position switches. Use supervised input states or a documented plausibility check that distinguishes an open wire from a proved endpoint. An asserted endpoint alone is insufficient at boot or after a fault. Record travel timeout, mutually impossible switch states and no movement. Alternative feedback can be an encoder plus a separate reference switch if the geared motor is chosen. [Local switch](https://bec-lb.com/products/micro-limit-switch-3pins-1a-125v)

## Costed shortlist

USD estimates for Lebanon, checked 2026-12-25. These are planning estimates, before shipping, and are subject to stock and part revision. Borrow the camera and reuse the Windows PC. Recheck price and availability before seeking procurement approval.

| Item | Qty | Extended estimate | Basis and alternatives |
|---|---:|---:|---|
| ESP32 DevKitC-style WROOM board | 1 | $11.99 | Reuse a known board for $0. Lower-cost ESP32-C3 board is listed at $5.00. [DevKitC](https://abouelzahab.com/catalog/ard-esp32-devkitc-development-board-esp32-devkitc-development-board), [C3](https://bec-lb.com/products/esp32-c3-4m-development-board-without-soldering) |
| SG90-class positional servo | 1 | $2.00 | Listed locally. Geared motor and driver estimate is $5.50 together, with the driver availability requiring confirmation. [Servo](https://electroslab.com/products/servo-sg90-9g-120-degree), [Motor](https://sparklablb.com/shop-actuators-drivers), [Driver](https://sparklablb.com/product-drv8833-motor-driver-1077) |
| Opposed IR beam pair | 1 | $8–12 | Reserve for local equivalent or sourcing cost. Exact local stock was unverified. Reflective module listed at $3, subject to its test limitations. [Local reflective module](https://sparklablb.com/product-infrared-obstacles-avoidance-sensor-803) |
| End-position switches | 2 | $0.80 | Two $0.40 SPDT switches. [Local listing](https://bec-lb.com/products/micro-limit-switch-3pins-1a-125v) |
| Enclosed 5 V 2 A supply candidate | 1 | $4.00 | Exact connector and compliance markings to verify. $6 enclosed alternative. [Local $4 listing](https://bec-lb.com/products/adapter-5v-2a), [Local $6 alternative](https://electroslab.com/products/micro-usb-power-adapter-5v-2a) |
| Logic USB cable, mount and lightweight guarded model | 1 set | $5–8 | Planning allowance. Reuse existing USB cable and fixture material where appropriate. |
| Physical cutoff, suitable protection, connections and level interface | 1 set | $5–8 | Planning allowance. Select DC-rated parts against measured peak current and exact module interfaces. |
| **Preferred planning subtotal** | | **$36.79–46.79** | Working ceiling $50 before delivery, subject to management approval. |

## Purchasing list for management review

Select one controller and one actuator option. The preferred package stays within the $50 pre-delivery ceiling at the quoted and estimated prices. Reusing a compatible controller brings the estimate to **$24.80–34.80**. Substituting the listed ESP32-C3 brings it to **$29.80–39.80**, conditional on confirming its actual pin and USB interfaces. Record shipping and any revised allowances in the approval before placing an order.

| Qty | Preferred item to quote | Acceptance before purchase |
|---:|---|---|
| 1 | ESP32-WROOM-32 DevKitC-style board, $11.99 | Check inventory first. Confirm module marking, board revision, 3.3 V GPIO, required exposed pins, USB port and Windows USB-to-UART driver. The supplier listing verifies the MCU and logic level. The exact board header layout remains a receiving check. [Local listing](https://abouelzahab.com/catalog/ard-esp32-devkitc-development-board-esp32-devkitc-development-board) |
| 1 | ElectroSlab C058 SG90 positional servo, $2.00 | Supplier must confirm exact angle, input threshold, voltage and peak current. Match it to the lightweight arm and the 1.5 A design ceiling. [Local listing](https://electroslab.com/products/servo-sg90-9g-120-degree) |
| 1 pair | Short-range opposed IR break beam, $8–12 reserve | Obtain a local quote for an open-collector pair comparable to Adafruit 2167. Verify logic interface, target span and proof-test capability. Local stock of the preferred pair is unconfirmed. [Reference part](https://www.adafruit.com/product/2167) |
| 2 | BEC 10022429 SPDT end-position switches, $0.80 total | Confirm stock and low-level contact suitability for the feedback input. [Local listing](https://bec-lb.com/products/micro-limit-switch-3pins-1a-125v) |
| 1 | BEC 10170021 enclosed 5 V DC, 2 A supply, $4.00 | Confirm regulated output, connector, polarity and appropriate compliance markings. Reserve 0.5 A of the nominal 2 A budget for margin. [Local listing](https://bec-lb.com/products/adapter-5v-2a) |
| 1 set | USB data cable, mounts, light arm and guard, $5–8 | Match cable to board, confirm the guarded model is light enough for the proposed test, and reuse inventory where possible. Planning allowance. |
| 1 set | DC-rated local cutoff, protection, connectors and level interface, $5–8 | Confirm DC ratings, safe initial state and suitability for the selected supply and load. Planning allowance. |

Prices were rechecked against public listings on 2026-12-25. The controller and 5 V supply were listed in stock. The servo and end-position switches had order pages, with availability to be confirmed before an order. The preferred beam and both materials allowances remain estimates. Review the shortlist, exact parts and total delivered quote before procurement. USB enumeration, GPIO observation, current and safe cutoff behavior are later bench acceptance checks.

## Interfaces and power review

| Boundary | Candidate interface and acceptance |
|---|---|
| Windows to board | USB for programming and redacted diagnostic status. Future authenticated command channel remains separate. Board identity binds tenant, point and controller. No network dispatch in this batch. |
| Sensor and control budget | Reserve inputs for obstacle, open and closed position, and power-cutoff status. Reserve outputs for obstacle self-test, position demand and disabled-by-default actuator enable. The alternate geared motor needs a second drive input and a fault input. Validate exact header pins for the chosen board and avoid boot strapping, flash and active USB/debug pins. |
| Signal levels | Use only confirmed 3.3 V-compatible inputs at MCU pins. Confirm any servo input threshold and use an appropriate level interface if required. Treat uncertain inputs as a fault. |
| Logic power | Windows USB feeds logic only. Allocate a planning 0.5 A USB budget and verify board brownout margin during a future wireless workload. |
| Actuator power | Separate enclosed 5 V, 2 A candidate gives a 10 W supply envelope for the servo profile. Reserve 0.5 A transient headroom and require measured actuator and branch peak at or below the remaining 1.5 A. These are design limits, not measured consumption. Current protection, cutoff and connector ratings require verification before any power-on. Evaluate a geared motor against its own rated supply and stall current. |

For the documented ESP32-WROOM DevKitC V4 candidate, reserve GPIO 32/33 for open/closed feedback, 25 for beam state, 26 for cutoff feedback, 27 for beam proof testing, 23 for demand and 22 for the default-inhibited enable interface. Reserve 21 and 19 for alternate drive and fault signals. This is a signal allocation for review. It must be checked against the supplied board markings, tooling and actual input/output stages before assembly. [DevKitC pin references](https://docs.espressif.com/projects/esp-idf/en/v4.4.7/esp32/hw-reference/esp32/get-started-devkitc.html)

## Fault review and later bench stages

The current simulator provides prior evidence for bounded command/outcome tracking. The table below is a design walkthrough for physical behavior. Physical response times, risk limits and repeatability remain unverified.

| Condition | Required behavior and future observation |
|---|---|
| Startup, reset, brownout or contradictory end positions | Outputs remain inhibited. Require observed valid sensor state and deliberate local reset or service. Verify no unexpected movement at power restoration. |
| Stale, substituted or repeated command | Reject transport/tenant/point mismatch or expired and duplicate command IDs. Accept once, check fresh eligibility, and reconcile uncertain outcomes by command ID. Verify physical execution cannot repeat after restart. |
| Database or network outage | Deny unverifiable entry. Keep local obstacle handling, cutoff and manual release independent. Do not resume an interrupted command automatically. |
| Blocked beam, stuck sensor or disconnection | Refuse closure without a valid clear observation, stop on interrupted clearance during close, and inhibit further movement after unresolved fault. Test sunlight, misalignment, opaque/reflective objects, missing power and stuck-clear conditions. |
| Missed endpoint, unexpected load or actuator fault | Stop with local inhibit and record a bounded fault. Inspect and explicitly reset. No escalation to a stronger actuator without design review. |
| Cutoff or egress demand | The cutoff removes local actuator energy without a network call. A manual mechanism or independent unobstructed bypass allows exit without software or electrical power. Verify separately from access processing. |

After approval, start with Windows USB recognition and indicator-only firmware with no actuator fitted. Use simulation and manually controlled sensor inputs to verify the matrix next. Require electrical and mechanical review before a separate guarded, unloaded actuator bench procedure. That review must set measured force, safe travel range, current, stopping time, clearance and pass/fail limits before energizing anything. Validate using non-person test objects with the route clear. Record observed outcomes and stop on unexpected movement, interference or overheating. Only later steps may request dispatch approval. No equipment was purchased, connected or moved in Step 83.

For this checkpoint, the disposable PostgreSQL 17.12 regression passed with `-ThroughMigration 28 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateOutcomeOnly`. Step 64 covered simulated movement, safety observations, restart, concurrent start/outcome, deadlines and rollback. Step 62.1 covered password and face command compatibility, replay, protected acknowledgement, cancellation and audit rollback. The cluster stopped and its credentials were removed. These results cover the simulator model. The physical responses in the fault table await bench verification.

The [software bench command](../firmware/README.md#step-86-software-bench) exercises the portable controller and synthetic inputs. The [commissioning checklist](MiniatureGateCommissioning.md) carries these provisional limits into a reviewable sign-off for future, separately authorized measurement.

## Step 134 review

Use the [revision 1 cost and connector schedule](GatePurchaseReview.md) for management review. Purchasing remains on hold.
