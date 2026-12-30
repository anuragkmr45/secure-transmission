import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { readDocumentationChapter } from '../lib/documentation.mjs';
import test from 'node:test';

const guide = await readDocumentationChapter('DEMO', 'ref-demo-windows-lan-demo');
const firewallHelper = await readFile(new URL('../demo/configure-demo-firewall.ps1', import.meta.url), 'utf8');

test('Windows LAN demo guide uses the stable firewall helper for all demo listeners', () => {
  assert.match(guide, /configure-demo-firewall\.ps1/u);
  assert.match(guide, /SecureTransmission\.Demo\.Admin\.8443/u);
  assert.match(guide, /SecureTransmission\.Demo\.App\.9443/u);
  assert.match(guide, /SecureTransmission\.Demo\.Broker\.9444/u);
  assert.match(guide, /Test-NetConnection 192\.168\.0\.8 -Port 8443/u);
  assert.match(guide, /Test-NetConnection 192\.168\.0\.8 -Port 9443/u);
  assert.match(guide, /Test-NetConnection 192\.168\.0\.8 -Port 9444/u);
  assert.match(guide, /required_demo_tcp_reachability_present: true/u);
  assert.match(guide, /ready_for_browser_demo: true/u);
  assert.match(guide, /Do not create manual wildcard rules/u);
  assert.match(guide, /Do not expose TCP 3000 or PostgreSQL 5432/u);
  assert.doesNotMatch(guide, /New-NetFirewallRule[\s\S]*-LocalPort 8443/u);
  assert.doesNotMatch(guide, /Remove-NetFirewallRule -DisplayName 'Secure Transmission LAN Demo'/u);
});

test('demo firewall helper owns exact access, application, broker, and management listeners', () => {
  assert.match(firewallHelper, /Name = 'SecureTransmission\.Demo\.Admin\.8443'[\s\S]*LocalPort = 8443/u);
  assert.match(firewallHelper, /Name = 'SecureTransmission\.Demo\.App\.9443'[\s\S]*LocalPort = 9443/u);
  assert.match(firewallHelper, /Name = 'SecureTransmission\.Demo\.Broker\.9444'[\s\S]*LocalPort = 9444/u);
  assert.match(firewallHelper, /Name = 'SecureTransmission\.Demo\.Admin\.8446'[\s\S]*LocalPort = 8446/u);
  assert.match(firewallHelper, /\$lanTargetPorts = @\([\s\S]*ListenerClass -eq 'lan-access'/u);
  assert.match(firewallHelper, /\$managementTargetPorts = @\(8446\)/u);
  assert.match(firewallHelper, /Get-ConflictingRules[\s\S]*-TargetPorts \$lanTargetPorts/u);
  assert.match(firewallHelper, /Get-ConflictingRules[\s\S]*-TargetPorts \$managementTargetPorts/u);
  assert.match(firewallHelper, /Assert-PrivateProfileAndInterface/u);
  assert.match(firewallHelper, /DefaultInboundAction -ne 'Block'/u);
  assert.match(firewallHelper, /LocalAddressNumber \$lanAddressNumber/u);
  assert.match(firewallHelper, /-AllowedRemoteRange \$cidrRange/u);
  assert.match(firewallHelper, /-AllowedRemoteRange \$managementDeviceRange/u);
});

test('integrated-IKE host preparation remains explicit in the Windows guide', () => {
  assert.match(
    guide,
    /configure-local-demo-host\.ps1[\s\S]*-ConfigureIntegratedIke `[\s\S]*-ReleaseWindowsIkePorts/u,
  );
  assert.match(guide, /Without `-ConfigureIntegratedIke`[\s\S]*only the first four rules/u);
  assert.match(guide, /SecureTransmission\.Local\.Admission\.9445/u);
});
