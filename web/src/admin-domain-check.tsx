import { useState } from 'react';
import { api, date } from './api';
import { Loading, Notice, useLoad } from './ui';
interface Check {
  kind: string;
  name: string;
  status: string;
  expected: string;
  observed: string[];
  detail: string;
}
interface Report {
  domain: string;
  checked_at: string;
  checks: Check[];
  passed: boolean;
}
interface Record {
  kind: string;
  name: string;
  content: string;
  priority?: number;
}
interface Plan {
  domain: string;
  revision: string;
  missing: number;
  conflicts: number;
  records: { record: Record; zone: string; status: string; detail: string; existing: unknown[] }[];
}
export function DomainDnsCheck({
  domain,
  cloudflare,
  notify,
}: {
  domain: string;
  cloudflare: boolean;
  notify: (message: string, error?: boolean) => void;
}) {
  const [epoch, setEpoch] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [applied, setApplied] = useState<Plan>();
  const data = useLoad<Plan | Report>(
    () =>
      cloudflare
        ? api<Plan>(`/api/admin/domains/${encodeURIComponent(domain)}/cloudflare`)
        : api<Report>(`/api/admin/domains/${encodeURIComponent(domain)}/dns-check`, 'POST'),
    [domain, cloudflare, epoch],
  );
  const plan = cloudflare ? applied || (data.data as Plan | undefined) : undefined;
  const report = !cloudflare ? (data.data as Report | undefined) : undefined;
  return (
    <>
      <p>
        {cloudflare
          ? 'Check the records stored in Cloudflare, then add missing mail records. Existing values and unrelated records are preserved.'
          : 'Compare public DNS with this server’s mail configuration. DNS caching can delay recent changes; this does not test firewall ports or actual mail delivery.'}
      </p>
      <button
        className="button"
        disabled={data.loading || busy}
        onClick={() => {
          setApplied(undefined);
          setError('');
          setEpoch((v) => v + 1);
        }}
      >
        Run check again
      </button>
      {(data.error || error) && (
        <Notice error>
          {data.error || error} {cloudflare && <a href="#admin/overview">Open API connections</a>}
        </Notice>
      )}
      {data.loading ? (
        <Loading>{cloudflare ? 'Checking Cloudflare…' : 'Checking public DNS…'}</Loading>
      ) : (
        <>
          {report && (
            <>
              <p className={`pill ${report.passed ? 'positive' : ''}`}>
                {report.passed ? 'DNS checks passed' : 'DNS needs attention'}
              </p>
              <p className="hint">Checked {date(report.checked_at)}</p>
              <div className="dns-records">
                {report.checks.map((check, index) => (
                  <div className="dns-record" key={index}>
                    <div>
                      <span className={`pill ${check.status === 'pass' ? 'positive' : ''}`}>
                        {check.status}
                      </span>
                      <strong>
                        {check.kind} · {check.name}
                      </strong>
                    </div>
                    <p>Expected</p>
                    <pre>{check.expected}</pre>
                    <p>Observed</p>
                    <pre>{check.observed.join('\n') || 'No records returned'}</pre>
                    <small>{check.detail}</small>
                  </div>
                ))}
              </div>
            </>
          )}
          {plan && (
            <>
              <p>
                {plan.missing} missing · {plan.conflicts} conflicts ·{' '}
                {plan.records.length - plan.missing - plan.conflicts} correct
              </p>
              <div className="dns-records">
                {plan.records.map((item, index) => (
                  <div className="dns-record" key={index}>
                    <div>
                      <span className={`pill ${item.status === 'correct' ? 'positive' : ''}`}>
                        {item.status}
                      </span>
                      <strong>
                        {item.record.kind} · {item.record.name}
                      </strong>
                    </div>
                    <pre>
                      {item.record.priority !== undefined ? `${item.record.priority} ` : ''}
                      {item.record.content}
                    </pre>
                    <small>
                      Cloudflare zone: {item.zone}. {item.detail}
                    </small>
                    {item.existing.length > 0 && (
                      <pre>{JSON.stringify(item.existing, null, 2)}</pre>
                    )}
                  </div>
                ))}
              </div>
              {plan.missing > 0 && (
                <button
                  className="button primary"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    setError('');
                    try {
                      const result = await api<{ created: number; plan: Plan }>(
                        `/api/admin/domains/${encodeURIComponent(domain)}/cloudflare`,
                        'POST',
                        { revision: plan.revision },
                      );
                      setApplied(result.plan);
                      notify(`${result.created} DNS records added to Cloudflare.`);
                    } catch (reason) {
                      setError(
                        reason instanceof Error
                          ? reason.message
                          : 'Cloudflare update failed. Run the check again before retrying.',
                      );
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  {busy ? 'Adding records…' : `Add ${plan.missing} missing records to Cloudflare`}
                </button>
              )}
              <p className="hint">
                Set the public server IPs in DNS settings to include A/AAAA records. Conflicts need
                review in Cloudflare. Reverse DNS is configured with the VPS provider.
              </p>
            </>
          )}
        </>
      )}
    </>
  );
}
