# Step 134 miniature gate purchase review · revision 1

**HOLD • 2026-12-27.** Tabletop planning only. No order, wiring, board access, movement or physical safety approval. The [Step 83 supplier record](MiniatureGateArchitecture.md#purchasing-list-for-management-review) supplies **all** historic Lebanon USD amounts and source links dated 2026-12-25. No fresh quotes. An unspecified revision or allowance is a purchase blocker.

| Line and candidate revision | Qty | Unit USD | Extended USD | Compatibility and disposition |
|---|---:|---:|---:|---|
| A · WROOM-32 DevKitC V4 reference | 1 | 11.99 | 11.99 | Prefer verified inventory. Require exact board photo, module, Windows USB bridge and header match. C3 conditional below. |
| B · ElectroSlab C058 SG90, revision pending | 1 | 2.00 | 2.00 | Positional only. Require supplier travel, voltage, signal threshold and stall/peak data. Reject continuous rotation and motor/driver swaps. |
| C · opposed IR pair, 2167 reference | 1 pair | 8–12 allowance | 8–12 | Quote exact receiver, range and test driver. Reflective substitute fails equivalence without separate review. |
| D · BEC 10022429 SPDT, revision pending | 2 | 0.40 | 0.80 | Separate open/closed feedback. Confirm low-current rating, mounting and diagnostic interface. |
| E · BEC 10170021 enclosed DC supply, revision pending | 1 | 4.00 | 4.00 | Require regulated 5 V 2 A, polarity, connector and compliance evidence. No bare mains parts. |
| F · USB data lead, light arm, guard, mount and manual bypass, mechanical revision pending | 1 set | 5–8 allowance | 5–8 | Quote or inspect inventory. Require independent release, clearance and guarding. |
| G · DC cutoff with auxiliary contact, protection, default-off switch, sensor supervision, level interface and harness, electrical revision pending | 1 set | 5–8 allowance | 5–8 | Require itemized ratings, connector keying, current protection, reverse feed prevention and circuit review. No software-only replacement. |

Fixed subtotal $18.79 plus allowances $18–28 gives **$36.79–46.79**. High estimate leaves $3.21 before the $50 ceiling. Delivery, taxes, exact substitutions and any missing protection costs remain unknown. Requote everything before approval. Return any excess to management. Reusing A gives $24.80–34.80. The $5 C3 alternative gives $29.80–39.80 only if qualified.

## Logical connector schedule

Reference checks on 2026-12-27 used the [DevKitC V4 headers and exclusive power inputs](https://docs.espressif.com/projects/esp-dev-kits/en/latest/esp32/esp32-devkitc/user_guide.html), [C3 DevKitM-1 reference](https://docs.espressif.com/projects/esp-dev-kits/en/latest/esp32c3/esp32-c3-devkitm-1/user_guide.html), [2167 receiver description](https://www.adafruit.com/product/2167) and [compiled reservations](../firmware/esp32/main/board_profile.h). Numbers below are GPIO identifiers. Connector labels are logical only. Each logic signal needs its logic return. Confirm the exact supplier pinout and loading before assigning physical contacts.

| Connector | WROOM | C3 | Direction and level at controller | Inhibited default and fault response |
|---|---:|---:|---|---|
| J1 USB data and logic supply | USB | USB | Host to logic 5 V and USB return, bidirectional data | No alternative board power input. Reset, loss or brownout inhibits motion. |
| J2 open | 32 | 0 | In, supervised 3.3 V | Unknown, no start on invalid position |
| J3 closed | 33 | 1 | In, supervised 3.3 V | Unknown, conflicting endpoints latch fault |
| J4 beam | 25 | 3 | In, open collector with 3.3 V pull-up and supervised supply | Missing proof or obstruction inhibits closure and stops closing |
| J5 cutoff feedback | 26 | 10 | In, independent dry auxiliary contact sensed at 3.3 V | Loss means cutoff, inhibit and require deliberate reset |
| J6 emitter proof | 27 | 4 | Out, 3.3 V control to current-rated switch | Default off, failed clear/blocked transition invalidates clearance |
| J7 demand, proposal only | 23 | unassigned | Out via isolated compatible level stage | No pulse at reset. No demand without valid enable. |
| J8 enable, proposal only | 22 | unassigned | Out via default-off 3.3 V interface | Hardware inhibit on floating, restart or fault |
| J9 protected branch | none | none | Separate DC source to physical cutoff and guarded load, separate branch return | Normally unpowered. Cutoff removes energy independently of feedback or software. |

No duplicates across the five reservations per profile or proposed WROOM outputs. Leave WROOM 21/19 unused. C3 GPIO4 conflicts with external JTAG use. Keep that mode excluded and C3 on hold pending actual pin availability and a reviewed output map. The 2167 reference needs a pull-up. Confirm effective range at the chosen supply. A single static input cannot prove wiring integrity. Verify independent supervision for shorts, open circuits, stuck-clear and sensor power loss before enabling closure.

## Release gates

Budget 0.5 A for USB logic including attached logic loads. The separate 5 V × 2 A envelope gives 10 W, including 0.5 A reserve. Reject branch peak above 1.5 A (7.5 W), including transient demand. Require isolated signal interfaces across the two power domains, no joined positive rails, no injection through unpowered I/O and no load return through USB. Keep 5 V off GPIO. Obtain reviewed interface schematic, DC ratings and fail-disabled tests before approval. The protection allowance does not establish suitability.

The [commissioning checklist](MiniatureGateCommissioning.md) owns future current, thermal, brownout, pin-state, beam coverage, cutoff, manual bypass, stopping distance, force and clearance measurements. Require approved limits and independently witnessed results. No person-sized gate or life-safety use.
