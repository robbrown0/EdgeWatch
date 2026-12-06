# EdgeWatch 0.6.0 R3 Release Notes

R3 supersedes R1 and R2.

R3 retains the Intelligent Blocking Foundation and the centralized runtime identity correction from R2. It also corrects the Reputation Live Activity response contract discovered after an R1 rollback restored the original R14 payload.

Changes:

- Live Activity polling is hard-capped at 50 grouped results through the browser, API, privileged helper, and storage layers.
- Grouped polling responses no longer include observation `details_json` content.
- Detailed provider and observation evidence remains available through the selected-IP details and timeline APIs.
- A regression fixture uses intentionally oversized observation details and proves the maximum polling page remains below the privileged helper response ceiling.
- Reputation influence still defaults to Shadow.
- Existing deterministic protection remains active.
- Reputation still cannot independently create a block.
