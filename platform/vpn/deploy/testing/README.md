# Secure Transmission tester package

Start with [the customer simulation runbook](CUSTOMER-SIMULATION-RUNBOOK.md). It covers the isolated lab, offline preparation, server and endpoint installation, registration, access policy, network enforcement, failure injection, HA, recovery and handover.

Read the [implementation handoff](IMPLEMENTATION-HANDOFF.md) for the exact
delivered behavior, completed source checks and remaining platform engineering
and native-build gates before assigning tests.

- [Test inventory](test-cases.json) contains the required case IDs, scope, platform, procedure and expected outcome.
- [Machine inventory template](machine-inventory.example.json) identifies each physical or virtual target and its failure domain.
- [OS compatibility matrix](OS-COMPATIBILITY-MATRIX.md) defines the requested release families and native prerequisites. [Broad coverage plan](coverage-plan.broad.example.json) retains all 55 baseline OS/architecture/profile rows; [broad machine inventory](machine-inventory.broad-coverage.example.json) assigns actual frozen targets. The [released catalog](coverage-catalog.json) prevents deleting untested combinations from a broad report. Templates are deliberately incomplete until testers resolve images, hardware and approvals.
- [Provider setup record](provider-setup-record.example.json) binds the selected external services to their executable installation, failover and recovery runbooks. Missing provider instructions or services block dependent tests.
- [Result template](results.template.json) records release binding, outcomes, defects, evidence hashes and approvals. A blank result is `NOT_RUN`, never a pass.
- [API request examples](examples) follow the current closed schemas. Replace sentinels with returned IDs and approved site values; do not add unknown fields.
- [Result preparation](prepare-test-run.mjs) creates every applicable case/target pair as `NOT_RUN` from the resolved machine inventory. [Result validation](validate-test-results.mjs) checks completeness, release/inventory binding and evidence file hashes; it does not authenticate signers or approve a release.

The test environment must be separate from customer production and from the review workstation. Installation and disruptive commands in this package are for that approved environment. The functional scope exercises the software on a smaller topology. The full HA scope additionally requires the customer-equivalent infrastructure and acceptance contracts; functional success does not establish HA.

Deployment scope (`functional` or `full-ha`) and OS coverage (`subset` or `broad`) are independent. A small functional lab remains `coverageMode: subset`. For the requested broad campaign, use `coverageMode: broad` and supply the same approved `--coverage-plan FILE` to both preparation and validation. Every released baseline row must remain in that plan. Unassigned required rows remain unaccepted; optional rows need an explicit evidenced approval for `DEFERRED` or `EXCLUDED`. Reports show these totals separately and cannot claim all planned platforms passed when any row is deferred. Windows runtime inventory records the bundled .NET/JavaFX versions; it does not require installing Node on Windows endpoints.

Use the exact signed release candidate throughout a test run. Every evidence file belongs in the approved evidence store outside the source tree. Preserve failing evidence and a defect reference; changing a JSON requirement to `true` does not prove the requirement.
