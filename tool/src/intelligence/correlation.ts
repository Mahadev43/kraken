import type { ToolRunOutput, SocketRecord } from '../tools/runners.js';
import type { SecurityFinding, FirewallSnapshot, ServiceSnapshot } from './types.js';
import { findingsEngine } from './findings.js';

export interface CorrelatedSystemContext {
  sockets: SocketRecord[];
  firewall: FirewallSnapshot;
  services: ServiceSnapshot[];
}

export class CorrelationEngine {
  /**
   * Correlates raw tool outputs and findings across multiple domains:
   * 1. Sockets + Firewall (determines true exposure vs protected wildcard bindings)
   * 2. Sockets + Systemd Services (identifies backing daemon for network listeners)
   * 3. Services + Audit Logs (correlates failures with system error events)
   */
  public correlate(toolResults: ToolRunOutput[]): {
    findings: SecurityFinding[];
    context: CorrelatedSystemContext;
  } {
    // 1. Extract base findings
    const findings = findingsEngine.extractFindings(toolResults);

    // 2. Extract structured system context
    const context = this.extractContext(toolResults);

    // 3. Correlate Sockets with Firewall
    this.correlateSocketsWithFirewall(findings, context);

    // 4. Correlate Sockets with Services
    this.correlateSocketsWithServices(findings, context);

    return { findings, context };
  }

  public extractContext(toolResults: ToolRunOutput[]): CorrelatedSystemContext {
    let sockets: SocketRecord[] = [];
    let firewall: FirewallSnapshot = {
      manager: 'none',
      active: false,
      rawSummary: 'Firewall status not evaluated'
    };
    const services: ServiceSnapshot[] = [];

    for (const res of toolResults) {
      if (res.status !== 'success' && res.status !== 'partial') continue;

      // Extract sockets
      if (res.toolId === 'ss') {
        for (const ev of res.evidence) {
          try {
            const parsed = JSON.parse(ev);
            if (parsed && Array.isArray(parsed.sockets)) {
              sockets = parsed.sockets as SocketRecord[];
              break;
            } else if (Array.isArray(parsed)) {
              sockets = parsed as SocketRecord[];
              break;
            }
          } catch {
            // Not a JSON socket list
          }
        }
      }

      // Extract firewall
      if (res.toolId === 'ufw' || res.toolId === 'nftables') {
        const out = (res.output || '') + '\n' + (res.summary || '');
        const isSuccess = res.status === 'success';
        const isActive =
          isSuccess &&
          !/not active|inactive|disabled|dead/i.test(out) &&
          (/running|active|enabled/i.test(out) || res.summary.includes('running'));

        const manager =
          /firewalld/i.test(out)
            ? 'firewalld'
            : res.toolId === 'ufw' || /ufw/i.test(out)
              ? 'ufw'
              : res.toolId === 'nftables' || /nftables/i.test(out)
                ? 'nftables'
                : 'none';

        // Extract open ports and services from firewalld or ufw output
        const openPorts: string[] = [];
        const openServices: string[] = [];
        const activeZones: string[] = [];

        const portsMatch = out.match(/ports:\s*([^\n]+)/i);
        if (portsMatch && portsMatch[1]) {
          openPorts.push(...portsMatch[1].trim().split(/\s+/).filter(Boolean));
        }

        const servicesMatch = out.match(/services:\s*([^\n]+)/i);
        if (servicesMatch && servicesMatch[1]) {
          openServices.push(...servicesMatch[1].trim().split(/\s+/).filter(Boolean));
        }

        const zoneMatch = out.match(/(\w[\w-]*)\s+\(active\)/i) || out.match(/Active zones?:\s*([^\n]+)/i);
        if (zoneMatch && zoneMatch[1]) {
          activeZones.push(zoneMatch[1].trim());
        }

        const policyKnown = Boolean(
          openPorts.length > 0 ||
          openServices.length > 0 ||
          activeZones.length > 0 ||
          /Default:\s*(?:deny|reject|allow)/i.test(out) ||
          /target:\s*(?:default|ACCEPT|DROP|REJECT)/i.test(out) ||
          /ALLOW/i.test(out)
        );

        firewall = {
          manager,
          active: isActive,
          statusKnown: isSuccess,
          policyKnown: isSuccess && policyKnown,
          activeZones: activeZones.length > 0 ? activeZones : undefined,
          openPorts: openPorts.length > 0 ? openPorts : undefined,
          openServices: openServices.length > 0 ? openServices : undefined,
          rawSummary: res.summary || 'Firewall inspected'
        };
      }

      // Extract services
      if (res.toolId === 'systemctl') {
        const lines = (res.output || '').split('\n');
        for (const line of lines) {
          const m = line.match(/^\s*(\S+\.service)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$/);
          if (m) {
            services.push({
              name: m[1]!,
              loadState: m[2]!,
              activeState: m[3]!,
              subState: m[4]!,
              description: m[5]?.trim() || undefined
            });
          }
        }
      }
    }

    // Safeguard: If firewall tool returned permission error, failed, or was permission-limited,
    // do not treat firewall status as known/verified inactive.
    const fwResult = toolResults.find((r) => r.toolId === 'ufw' || r.toolId === 'nftables');
    if (fwResult && (fwResult.status === 'permission_error' || fwResult.permissionLimited || fwResult.status === 'failed')) {
      if (!firewall.active) {
        firewall.statusKnown = false;
        firewall.policyKnown = false;
        firewall.rawSummary = fwResult.summary || 'Firewall inspection is incomplete or permission-limited.';
      }
    }

    return { sockets, firewall, services };
  }

  private correlateSocketsWithFirewall(
    findings: SecurityFinding[],
    context: CorrelatedSystemContext
  ): void {
    const { firewall } = context;

    for (const f of findings) {
      if (f.sourceTool !== 'ss' || !f.metadata?.port) continue;
      const port = Number(f.metadata.port);
      const protocol = String(f.metadata.protocol ?? 'tcp').toLowerCase();
      const processName = String(f.metadata.process ?? 'service');

      // Common service names for port lookup in firewalld
      const portToServiceName: Record<number, string> = {
        22: 'ssh',
        80: 'http',
        443: 'https',
        53: 'dns',
        123: 'ntp',
        9090: 'cockpit',
        631: 'ipp'
      };

      const serviceName = portToServiceName[port];
      const portKey = `${port}/${protocol}`;

      const isPortExplicitlyOpen = Boolean(
        firewall.openPorts?.some((p) => p.toLowerCase() === portKey) ||
        (serviceName && firewall.openServices?.some((s) => s.toLowerCase() === serviceName))
      );

      if (f.id.includes('wildcard')) {
        f.correlated = true;

        if (!firewall.statusKnown) {
          // Firewall state is incomplete or was not evaluated: report UNKNOWN
          f.severity = 'medium';
          f.title = `Wildcard Listener (Reachability UNKNOWN: Firewall Incomplete): ${protocol.toUpperCase()}:${port} (${processName})`;
          f.description = `Service "${processName}" is listening on wildcard (${f.metadata.address}:${port}), but host firewall status is unknown or the inspection check was incomplete.`;
          f.severityRationale = `Firewall state is unverified. External reachability cannot be determined without confirmed packet filtering rules.`;
          f.confidence = 'low';
          f.evidence.push('Firewall inspection: incomplete or unverified');
          f.recommendedAction = `Inspect host firewall state manually (e.g. \`systemctl status firewalld\` or \`ufw status\`) to determine inbound reachability for port ${port}.`;
        } else if (firewall.active) {
          if (!firewall.policyKnown) {
            // Firewall is active, but zone rules / policy could not be determined: report UNKNOWN
            f.severity = 'medium';
            f.title = `Wildcard Listener (Reachability UNKNOWN: Firewall Ingress Rules Incomplete): ${protocol.toUpperCase()}:${port} (${processName})`;
            f.description = `Service "${processName}" is listening on wildcard (${f.metadata.address}:${port}) and firewall (${firewall.manager}) is active, but specific ingress filtering rules could not be parsed.`;
            f.severityRationale = `Firewall is active, but zone/policy rules could not be parsed. External reachability remains unverified.`;
            f.confidence = 'low';
            f.evidence.push(`Firewall state: active (${firewall.manager})`, 'Ingress zone rules: incomplete or unparsed');
            f.recommendedAction = `Verify firewall ingress rules for port ${portKey} using \`firewall-cmd --list-all\` or \`ufw status verbose\`.`;
          } else if (isPortExplicitlyOpen) {
            // Port is wildcard listening AND explicitly open in firewall
            f.severity = 'high';
            f.title = `Externally Exposed Service: ${protocol.toUpperCase()}:${port} (${processName})`;
            f.description = `Service "${processName}" is listening on wildcard (${f.metadata.address}:${port}) and port ${port} is explicitly allowed through the active ${firewall.manager} firewall.`;
            f.severityRationale = `Correlated with active firewall: Incoming network traffic to port ${port} is allowed through the firewall, making this service accessible to external devices on the network.`;
            f.confidence = 'high';
            f.evidence.push(
              `Firewall state: active (${firewall.manager})`,
              `Port ${portKey} is permitted in active firewall rules`
            );
            f.recommendedAction = `Ensure "${processName}" enforces strong authentication and encryption, or close port ${portKey} in the firewall if external access is not required.`;
          } else {
            // Port is wildcard listening BUT protected by default-drop firewall
            f.severity = 'info';
            f.title = `Wildcard Listener Protected by Firewall: ${protocol.toUpperCase()}:${port} (${processName})`;
            f.description = `Service "${processName}" is listening on all interfaces (${f.metadata.address}:${port}), but incoming traffic to port ${port} is blocked/unopened in the active ${firewall.manager} firewall.`;
            f.severityRationale = `Correlated with active firewall: Although bound to a wildcard address, inbound traffic is blocked by default in the active host firewall.`;
            f.confidence = 'high';
            f.evidence.push(
              `Firewall state: active (${firewall.manager})`,
              `Port ${portKey} is not in allowed firewall ports/services list`
            );
            f.recommendedAction = `No immediate remediation needed. Maintain current firewall ingress policy and bind to 127.0.0.1 if only internal access will ever be needed.`;
          }
        } else {
          // Firewall is verified INACTIVE
          f.severity = 'high';
          f.title = `Unprotected Wildcard Listener: ${protocol.toUpperCase()}:${port} (${processName})`;
          f.description = `Service "${processName}" listens on wildcard (${f.metadata.address}:${port}) with host firewall verified inactive.`;
          f.severityRationale = `Correlated with verified inactive firewall: Without packet filtering, port ${port} is directly reachable by any host capable of routing packets to this machine.`;
          f.confidence = 'high';
          f.evidence.push('Firewall state: verified inactive or unconfigured');
          f.recommendedAction = `Enable the host firewall (e.g. \`systemctl enable --now firewalld\` or \`ufw enable\`) to protect open ports against unauthorized ingress.`;
        }
      }
    }
  }

  private correlateSocketsWithServices(
    findings: SecurityFinding[],
    context: CorrelatedSystemContext
  ): void {
    const { services } = context;
    if (services.length === 0) return;

    for (const f of findings) {
      if (f.sourceTool !== 'ss' || !f.metadata?.process) continue;
      const proc = String(f.metadata.process).toLowerCase();

      // Find matching systemd service
      const matchedService = services.find((s) =>
        s.name.toLowerCase().includes(proc) ||
        (s.description && s.description.toLowerCase().includes(proc))
      );

      if (matchedService) {
        f.metadata.systemdService = matchedService.name;
        f.metadata.serviceState = matchedService.activeState;
        f.evidence.push(`Systemd service unit: ${matchedService.name} (${matchedService.activeState}/${matchedService.subState})`);
      }
    }
  }
}

export const correlationEngine = new CorrelationEngine();
