# Task 4: SBOM Vulnerability Triage Tool

## Version Comparison Tests (6 Pairs)
- `1.10.0` > `1.9.3`
- `2.0.0` > `1.9.9`
- `4.0.0` > `4.0.0-rc.1`
- `1.2.0` == `1.2.0`
- `0.9.1` < `1.0.0`
- `3.10.2` > `3.2.9`

## Top 5 Fixes (Order: Exploited First, Then Internet-Reachable)
| Program | Part (Current) | Advisory | Target Version | Owner | Deadline |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `booking-api` | `nargzip` (`2.5.0`) | `OPA-2026-0574` | Verify fixed version in advisory | Booking API Team | 24 hours |
| `booking-api` | `rav-mime` (`1.4rc1`) | `OPA-2026-0623` | Verify fixed version in advisory | Booking API Team | 24 hours |
| `booking-web` | `kav-parse` (`2.4.0-rc.2`) | `OPA-2026-0102` | `2.4.0` | Booking Web Team | 24 hours |
| `booking-web` | `bha-crypt` (`0.3.6`) | `OPA-2026-0546` | `1.0.0` | Booking Web / Auth | 24 hours |
| `booking-api` | `vash-yaml` (`5.1`) | `OPA-2026-0205` | `5.4.0` | Booking API Team | 72 hours |

## Manager Summary (One Page)
Ghatpath Coach Lines depends on its public booking website and booking API for customers to search and book tickets. A check of the software parts inside both programs found 42 known weaknesses, including 4 that are already being used in real attacks. If left unfixed, attackers could disrupt bookings, alter data, or expose customer records. We are asking for an urgent update window so the booking website and API teams can install the top 5 fixes first—starting with the 4 actively attacked flaws (`kav-parse` to `2.4.0`, `bha-crypt` to `1.0.0`, and confirming exact patch versions for `nargzip` and `rav-mime`)—and then run one quick re-check to confirm the fixes worked.
