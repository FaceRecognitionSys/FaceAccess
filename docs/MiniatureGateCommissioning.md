# Miniature gate commissioning checklist

Run the [software bench harness](../firmware/README.md#step-86-software-bench) before submitting a hardware request. Its native tests, loopback TLS and disposable database exercise in-memory intents and simulated history. Independent electrical and mechanical acceptance remains pending. Step 83's shortlisted parts and $36.79–46.79 estimate before delivery remain provisional. Obtain separate approval for procurement, indicator-only commissioning and any later energy applied to an actuator. [Architecture and purchasing shortlist](MiniatureGateArchitecture.md)

## Before power — Pending physical verification

- Record each received part and board revision, its verified pin map, connector polarity and expected supply and input thresholds. Compare the selected parts with the Step 83 shortlist. Refer substitutions or conflicting specifications for review.
- Review the 3.3 V MCU signal boundary and confirm the chosen interface keeps 5 V off MCU inputs. Use the Step 83 planning envelopes of 0.5 A for USB logic and a separate 5 V, 2 A servo supply. Require at most 1.5 A measured branch peak including transients, reserving 0.5 A. These envelopes apply to the shortlisted positional servo profile. A geared motor requires its own approved supply, cutoff and driver review.
- Verify the documented default-disabled actuator interface, DC cutoff ratings, independent obstacle and endpoint observations and manually operable release or unobstructed exit bypass. Record the operator, reviewer, component labels and stop authority. Bench work remains blocked by unknown ratings, an incomplete release path or an unsigned electrical review.

## Indicator-only — Pending physical verification

- With actuator power disconnected and the actuator excluded from the test setup, record Windows USB enumeration, toolchain version, observed logic voltage and peak USB current. Check for brownouts and unexpected enable indications during startup, reset and loss of communications.
- Record indicator and feedback behavior for controlled clear, blocked and unknown obstacle readings, missing sensor power, open or contradictory end-position inputs and cutoff changes. Pass only if startup and unproved position inhibit movement, STOP takes priority and reconnection never resumes an interrupted command automatically. An unproved clear signal prevents closure.
- Exercise the independent release or bypass with application, network and controller power unavailable. The release must remain usable, and the indicator must never treat it as permission for powered motion. Stop and document any mismatch before requesting the guarded stage.

## Guarded actuator stage — Separate approval required

Before applying actuator energy, have the responsible electrical and mechanical reviewers set the acceptable travel, clearance, force, stopping time and measurement methods for the exact miniature assembly. The Step 84 software values of 100 ms sensor age and 1,000 ms motion timeout are test inputs. Field limits require separate measurements and approval.

| Measurement and acceptance evidence | Status |
|---|---|
| Rail voltage, branch transient current and supply recovery across boot, travel and safe cutoff. Remain within the approved limits and verify no unexpected enable on power restoration. | Pending |
| Position accuracy, travel time, stopping time and clearance measured under the approved guarded unloaded protocol. Demonstrate proved endpoints and no movement beyond the approved travel. | Pending |
| Obstacle response latency and force with non-person test objects. Include ambient-light, misalignment and loss-of-sensor cases. Unproved clearance must inhibit closure. | Pending |
| Cutoff behavior and independent egress with local power or network unavailable. Demonstrate no automatic restart after restoring power or connection. | Pending |

Keep the route clear and the independent cutoff available at the bench. Stop on unexpected motion, lost clearance, overheating, overcurrent, failed cutoff or loss of independent egress. Record readings and test conditions, the equipment used, the observed outcome and the reviewer's disposition. Require independent sign-off before changing the setup or advancing to a later hardware stage. Physical dispatch and deployment require their own approval.
