import { fetchCentralFailures } from '../../lib/centralApi';
import { SOURCE_TABLE_LABEL, fmtTime, label, shortId } from '../../lib/centralView';
import { Card, Empty, ErrorBox, Loading, Table, useLoad } from './ui';

// What is failing, and what was refused. Row ids and reasons only; no record content is shown here.
export default function Failures() {
  const { data: f, loading, error, retry } = useLoad(() => fetchCentralFailures({ limit: 100 }), []);
  if (loading) return <Loading />;
  if (error) return <ErrorBox message={error} onRetry={retry} />;
  const nothing = f.rejections.length === 0 && f.sync.length === 0 && !f.correlation && !f.skipped_decisions_24h;
  return (
    <div className="space-y-3">
      {nothing && <Empty>Nothing is failing, and no rows were rejected.</Empty>}
      {f.sync.length > 0 && (
        <Card title="Sources reporting an error">
          <Table head={['Source', 'Failed runs in a row', 'Last success', 'Last error']}>
            {f.sync.map((s) => (
              <tr key={s.source_table}>
                <td className="px-3 py-2">{label(SOURCE_TABLE_LABEL, s.source_table)}</td>
                <td className="px-3 py-2">{s.consecutive_failures}</td>
                <td className="px-3 py-2">{fmtTime(s.last_success_at)}</td>
                <td className="px-3 py-2 text-xs text-red-700">{s.last_error || '—'}</td>
              </tr>
            ))}
          </Table>
          <p className="mt-1 text-xs text-slate-500">The engine retries by itself; a failed batch is read again on the next run, so no event is lost.</p>
        </Card>
      )}
      {f.correlation && (
        <Card title="Correlation is reporting an error">
          <p className="text-sm text-red-700">{f.correlation.last_error || 'Failed runs in a row: ' + f.correlation.consecutive_failures}</p>
        </Card>
      )}
      {f.skipped_decisions_24h > 0 && <p className="text-sm text-slate-600">{f.skipped_decisions_24h} correlation group(s) were not made incidents in the last 24 hours (rule off or below the minimum strength).</p>}
      {f.rejections.length > 0 && (
        <Card title="Rows the engine refused (kept in the source table, not lost)">
          <Table head={['Source', 'Row', 'Reason', 'Attempts', 'Last seen']}>
            {f.rejections.map((r) => (
              <tr key={`${r.source_table}-${r.source_row_id}`}>
                <td className="px-3 py-2">{label(SOURCE_TABLE_LABEL, r.source_table)}</td>
                <td className="px-3 py-2 text-xs">{shortId(r.source_row_id)}</td>
                <td className="px-3 py-2">{String(r.reason).replace(/_/g, ' ')}</td>
                <td className="px-3 py-2">{r.attempts}</td>
                <td className="px-3 py-2">{fmtTime(r.last_rejected_at)}</td>
              </tr>
            ))}
          </Table>
        </Card>
      )}
    </div>
  );
}
