# EdgeWatch 0.6.1 R7 UAT Checklist

Release status before completion: UAT Candidate.

- [ ] 1. Install R7 through the normal package.
- [ ] 2. Confirm R7 health identity.
- [ ] 3. Log in through the normal authentication path.
- [ ] 4. Open a new authenticated dashboard page.
- [ ] 5. Confirm oauth2-proxy traffic is shown as a local process flow.
- [ ] 6. Compare EdgeWatch process attribution with `sudo ss` output.
- [ ] 7. Confirm direction is outbound from the EdgeWatch node.
- [ ] 8. Confirm process and systemd unit appear.
- [ ] 9. Confirm HTTPS appears.
- [ ] 10. Confirm Microsoft identity classification appears only when evidence supports it.
- [ ] 11. Confirm the Microsoft datacenter is labeled Remote infrastructure location.
- [ ] 12. Confirm it is not presented as the user location.
- [ ] 13. Confirm two sockets show two active flows.
- [ ] 14. Confirm repeated snapshots do not inflate the active-flow count.
- [ ] 15. Route traffic from another internal device through EdgeWatch.
- [ ] 16. Confirm it appears as `forwarded_client`.
- [ ] 17. Confirm the source device or source address appears.
- [ ] 18. Confirm the path or tunnel appears.
- [ ] 19. Confirm no local process is falsely assigned.
- [ ] 20. Confirm the remote device application is marked unavailable.
- [ ] 21. Test two internal devices using the same destination.
- [ ] 22. Confirm they remain separate.
- [ ] 23. Test container traffic when applicable.
- [ ] 24. Confirm container and host traffic remain separate.
- [ ] 25. Close flows and confirm active counts decrease.
- [ ] 26. Confirm history remains according to design.
- [ ] 27. Confirm no tokens, cookies, codes, secrets, query strings, or sensitive headers appear.
- [ ] 28. Confirm Viewer and Admin roles.
- [ ] 29. Confirm World Map stability.
- [ ] 30. Confirm Streaming Activity remains in the R5 location.
- [ ] 31. Confirm no page jumping.
- [ ] 32. Confirm no horizontal overflow.
- [ ] 33. Record Accepted, Rejected, or Accepted with findings.

## Evidence to retain

Record package checksum, installation log, service status, relevant journal excerpts, health JSON, protected API status, `sudo ss` comparison, screenshots, flow IDs, device and path evidence, and final acceptance decision. Redact private addresses and identities before sharing outside the trusted UAT process.

Human UAT must not be marked passed automatically.

## V3 correction checks

- [ ] Confirm the agent journal has no repeated DNS parser traceback.
- [ ] Confirm configured identity hostname evidence appears when current DNS answers are available.
- [ ] Confirm a DNS failure does not remove active local or forwarded flows.
- [ ] Confirm failed DNS resolution is retried at a bounded interval rather than every collection cycle.

- [ ] Confirm R7 web shutdown completes within the bounded graceful window during rollback or restart and does not require a systemd timeout kill.
- [ ] Confirm the installer output reports `connection_intelligence_model` as `edgewatch.connection.v1` and `connection_collection_ok` as true.
