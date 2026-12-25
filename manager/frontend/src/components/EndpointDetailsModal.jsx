import Modal from './Modal';
import { formatRelativeTime } from '../lib/time';
import { CAPABILITY_CLASSES, CAPABILITY_LABELS, PLATFORM_LABELS, capabilityRows, platformOf } from '../lib/endpointPlatform';

// What the endpoint's agent reports about itself: platform, OS and, module
// by module, what it can do there.
export default function EndpointDetailsModal({ endpoint, onClose }) {
  const platform = platformOf(endpoint);
  const rows = capabilityRows(endpoint);
  const unsupported = Array.isArray(endpoint.unsupported_policies) ? endpoint.unsupported_policies : [];
  const facts = [
    ['Platform', PLATFORM_LABELS[platform]],
    ['Operating system', endpoint.os_name && endpoint.os_name !== 'Windows' ? endpoint.os_name : endpoint.os_version],
    ['Kernel', endpoint.kernel_version],
    ['Architecture', endpoint.architecture],
    ['Agent version', endpoint.agent_version],
    ['Status', endpoint.status === 'online' ? 'Online' : 'Offline'],
    ['Last heartbeat', formatRelativeTime(endpoint.last_seen_at)],
  ];
  return (
    <Modal title={endpoint.display_name || endpoint.hostname} onClose={onClose}>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto text-sm" data-testid="endpoint-details">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          {facts.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-slate-500">{k}</dt>
              <dd className="text-slate-900">{v || 'Not reported'}</dd>
            </div>
          ))}
        </dl>
        {rows.length > 0 ? (
          <table className="min-w-full">
            <thead>
              <tr className="text-left text-xs uppercase tracking-wide text-slate-500">
                <th className="py-1 pr-3">Module</th><th className="py-1 pr-3">Monitoring</th><th className="py-1">Enforcement</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.module} className="border-t border-slate-100 align-top">
                  <td className="py-1.5 pr-3 text-slate-900">
                    {r.label}
                    {r.detail && <span className="block text-xs text-slate-500">{r.detail}</span>}
                  </td>
                  <td className={`py-1.5 pr-3 ${CAPABILITY_CLASSES[r.monitoring]}`}>{CAPABILITY_LABELS[r.monitoring]}</td>
                  <td className={`py-1.5 ${CAPABILITY_CLASSES[r.enforcement]}`}>{CAPABILITY_LABELS[r.enforcement]}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="text-slate-500">
            {platform === 'windows' ? 'Windows agents have every module; they report no separate list.' : 'This agent has not reported its capabilities.'}
          </p>
        )}
        {unsupported.length > 0 && (
          <div className="rounded-md border border-amber-200 bg-amber-50 p-3 text-amber-900">
            <p className="font-medium">Policies not in effect on this endpoint</p>
            <ul className="mt-1 list-disc pl-5">
              {unsupported.map((p) => <li key={p.policy_id}>{p.type}: {p.reason || 'not supported on this platform'}</li>)}
            </ul>
          </div>
        )}
      </div>
    </Modal>
  );
}
