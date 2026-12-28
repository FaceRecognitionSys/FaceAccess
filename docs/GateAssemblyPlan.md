# FA-144 · Tabletop assembly and wiring plan · R1

**HOLD — offline design review only, 2026-12-28.** No procurement, assembly, connection, flashing, energized test or dispatch authority. Scale-free study for an unloaded model using non-person targets. No life-safety use. Any substitution, board change, new drawing or pin assignment requires a new reviewed revision. Keep the Git revision with each review.

## M1 · Front elevation, looking along the model lane

```text
           <---------- guard inside width W ---------->
           +-----------------------------------------+   ^
           |    C_top                                |   |
           |    :    . . . . .                       |   |
           |    | D1 open     . .    swept sector    |   |
           |    |                 .                  |   | H
           |    | L                 .                |   |
           | [B]O=====================  < C_tip >    |   |
           |    D2 closed    F lightweight arm       |   |
           | [pivot shield]     h                    |   |
           +-----------------------------------------+   v
           ================= base datum ==============
```

O is the retained pivot. Vertical and horizontal lines are alternative end positions, never concurrent arms. The arc is illustrative. Verify actual angular travel, end stops and switch actuation from measured geometry. D1 and D2 observe position independently of demand. Neither switch serves as a structural stop. The guard encloses the hinge, coupler, pinch points and full swept volume including possible drop on energy loss. Require independent restraint against unintended descent.

## M2 · Plan, looking down on base

```text
                 model travel ↑                     ↑ open bypass
    +-------------------------------+          +-----------+
    | F guarded lane                |          |           |
    | B/O=================== tip    |          |     F     |
    |       : offset s              |          |     ↑     |
    | C Tx - - beam at z - - - C Rx |          |     ↑     |
    |       non-person target ↑     |          |           |
    +-------------------------------+          +-----------+
    [A logic] [G isolation] [E load supply]     <--- b --->
    [G independent cutoff]   outside sweep
```

The bypass must remain unobstructed without controller, network or power. Keep wiring, fixtures and guard doors outside it. The cutoff and release must be reachable outside the hazard area. One opposed beam is a candidate detection line, never assumed to cover the volume. Hold on any undetected hazard. No assumption that a beam edge proves completed passage.

**Dimension register, mm unless noted.** All values HOLD pending signed mechanical drawing and independent inspection. Record base footprint and anchor spacing, pivot coordinates and height h, arm reach L including tip, mass (g), angles (degrees), guard W/H/depth, swept and drop envelopes, deflection, overtravel, C_top, C_tip, hinge and side gaps, lane width, bypass b, sensor offset s and height z. For each record nominal, tolerance, measured extreme, approved minimum/maximum, drawing reference and reviewer. Require worst-case clearance through all travel and loss-of-power positions. Never infer dimensions from the sketch.

## B1 · Parts register

[Step 134 line evidence](GatePurchaseReview.md) and [supplier record](MiniatureGateArchitecture.md) control these provisional candidates. USD extended estimates from the original review only. All supplier revisions, lot identities and quotes are pending.

| ID | Qty | Candidate and interface | USD | Blocking qualification |
|---|---:|---|---:|---|
| A | 1 | DevKitC V4 WROOM-32 reference, J1–J8 | 11.99 | HOLD · actual module, bridge, header, power input, boot state and Windows identity |
| B | 1 | C058 positional SG90, J7–J9 | 2.00 | HOLD · travel, voltage, pulse interface, stall/peak, drop and thermal data. No continuous rotation |
| C | 1 pair | Opposed IR 2167 reference, J4/J6 | 8–12 | HOLD · actual receiver, range, active proof driver, sensor power and coverage |
| D | 2 | 10022429 SPDT D1/D2, J2/J3 | 0.80 | HOLD · low-current switching, supervision, independent mounts and trip geometry |
| E | 1 | 10170021 enclosed regulated 5 V 2 A candidate, J9 | 4.00 | HOLD · compliance, DC rating, polarity, connector and transient recovery |
| F | 1 set | J1 cable, base, light arm, guards, bypass | 5–8 | HOLD · USB data rating, restraints, fixings, clearances, independent release |
| G | 1 set | Protection and supervised interfaces J2–J9 | 5–8 | HOLD · itemized isolation, default-off switch, auxiliary cutoff, protection, harness and ratings |

**Budget gate.** $18.79 fixed + $18–28 allowances = $36.79–46.79. Upper estimate leaves $3.21 before the **$50** ceiling. Require available inventory evidence or dated, itemized quotes including tax, shipping, connectors, mounting, protection and test costs. Record vendor, exact revision, quantity, validity and delivered total. Hold on missing lines, unreviewed substitutions or excess cost. Separate written purchase authority required even within budget.

## E1 · Logical point-to-point schedule

GPIO reservations from [board profiles](../firmware/esp32/main/board_profile.h). Every physical contact, cable size, protection rating, test point location and connector key is HOLD pending reviewed schematic. IN/OUT relative to A. L and P are distinct logic and protected load returns. Never join positive rails, return load current through USB or feed unpowered pins. Require isolation across domains. TP labels are proposed observation points only.

| ID | WROOM | C3 | Path and level | Return | Protection, default and test point |
|---|---|---|---|---|---|
| J1 | USB | USB | F host data and 5 V to A | L | Sole board supply, 0.5 A planning maximum including logic loads. TP1 logic rail |
| J2 | 32 | 0 | D1 via G to A OPEN IN 3.3 V | L | Supervised, unknown inhibits. TP2 open proof |
| J3 | 33 | 1 | D2 via G to A CLOSED IN 3.3 V | L | Supervised, conflict faults. TP3 closed proof |
| J4 | 25 | 3 | C receiver via G to A IN 3.3 V | L | Supervised sensor supply, pull-up and proof, unknown blocks. TP4 beam |
| J5 | 26 | 10 | G dry auxiliary to A IN 3.3 V | L | Independent cutoff feedback, unknown inhibits. TP5 auxiliary |
| J6 | 27 | 4 | A OUT 3.3 V to G rated C emitter switch | L | Off at boot, failed proof blocks. TP6 proof |
| J7 | HOLD | HOLD | A demand via G isolation to B, 3.3 V logic | L/P isolated | No pulse, load threshold pending. TP7 isolated demand |
| J8 | HOLD | HOLD | A enable via G isolation to branch switch, 3.3 V logic | L/P isolated | Floating or reset disabled. TP8 enable |
| J9 | DC | DC | E separate 5 V DC via G protection, independent cutoff and default-off switch to B | P | De-energized, keyed and reverse-feed protected. TP9 load rail/current |

WROOM 23/22 remain review candidates only for J7/J8. Keep 21/19 unused. C3 external JTAG conflicts with GPIO4 proof and is excluded. C3 output map unresolved. J5 observes the auxiliary only. Physical energy isolation must work without J5 or software. Require a signed power tree accounting for every load, including sensor supervision and isolated interface supplies. Hold if the separate branch exceeds 1.5 A including transients or lacks its 0.5 A reserve. No direct 5 V GPIO path.

## Release sequence · all stages on hold

| Stage | Required review evidence before advancement |
|---|---|
| R0 design | Freeze M1/M2 dimensions, B1 revisions and cost, E1 schematic, risk assessment, instrumentation and approved limits. Separate procurement decision. |
| R1 unpowered | After separate authorization, compare received items to B1. Review base and bypass first, then guarded mechanics and independent endpoints, then segregated harness, polarity, continuity, isolation and cutoff path. Resolve deviations before any power. |
| R2 indicators | Separate board and firmware approval. Actuator absent, branch isolated. Require startup, fault, proof and unpowered release evidence per [commissioning checklist](MiniatureGateCommissioning.md). |
| R3 guarded unloaded | Separate energy approval after R2 sign-off. Require independent stop authority, guarded unloaded evidence and limits before considering the arm. |
| R4 guarded model | Separate miniature assembly approval. Require non-person fixtures and witnessed safety matrix for the frozen revision. No automatic release to deployment. |

Every transition requires dated operator and independent reviewer disposition, configuration ID, recorded deviations, corrective evidence and explicit next-stage authorization. Any mismatch, unsafe clearance or unknown remains HOLD.
