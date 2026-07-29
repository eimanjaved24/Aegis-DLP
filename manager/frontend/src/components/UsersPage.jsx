import { useEffect, useState } from 'react';
import { listUsers, updateUserRole } from '../lib/api';
import { useAuth } from '../hooks/useAuth';
import PageHeader from './PageHeader';

const ROLES = ['super_admin', 'admin', 'auditor', 'read_only'];

const ROLE_LABELS = {
  super_admin: 'Super admin',
  admin: 'Admin',
  auditor: 'Auditor',
  read_only: 'Read only',
};

// Color-codes the role select itself so tiers are scannable at a glance,
// the same way DetectionsPage/PoliciesPage color-code status -- rather
// than adding a separate read-only badge next to an otherwise-plain
// dropdown.
const ROLE_CLASSES = {
  super_admin: 'border-violet-500/30 bg-violet-500/15 text-violet-300',
  admin: 'border-blue-500/30 bg-blue-500/15 text-blue-300',
  auditor: 'border-amber-500/30 bg-amber-500/15 text-amber-400',
  read_only: 'border-line bg-surface-1 text-ink-muted',
};

export default function UsersPage() {
  const { user } = useAuth();
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [actionError, setActionError] = useState(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const data = await listUsers();
      setUsers(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleRoleChange(id, role) {
    setActionError(null);
    try {
      const updated = await updateUserRole(id, role);
      setUsers((current) => current.map((u) => (u.id === id ? updated : u)));
    } catch (err) {
      setActionError(err.message);
    }
  }

  if (loading) return <p className="p-6 text-ink-muted">Loading users...</p>;
  if (error) return <p className="p-6 text-red-400">Failed to load users: {error}</p>;

  return (
    <div className="space-y-3">
      <PageHeader title="Users" description="Manage roles and access across your team." />

      {actionError && <p className="text-sm text-red-400">{actionError}</p>}
      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="min-w-full divide-y divide-line text-sm">
          <thead className="bg-surface-1">
            <tr>
              <Th>Email</Th>
              <Th>Role</Th>
              <Th>Joined</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line bg-surface-2">
            {users.map((u) => (
              <tr key={u.id} className="hover:bg-surface-1">
                <td className="whitespace-nowrap px-4 py-3 font-medium text-ink">
                  {u.email}
                  {u.id === user.id && <span className="ml-2 text-xs text-ink-faint">(you)</span>}
                </td>
                <td className="whitespace-nowrap px-4 py-3">
                  <select
                    value={u.role}
                    disabled={u.id === user.id}
                    onChange={(e) => handleRoleChange(u.id, e.target.value)}
                    className={`rounded-full border px-2.5 py-1 text-xs font-medium capitalize disabled:opacity-50 ${ROLE_CLASSES[u.role] || ROLE_CLASSES.read_only}`}
                  >
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {ROLE_LABELS[r] || r}
                      </option>
                    ))}
                  </select>
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                  {new Date(u.created_at).toLocaleDateString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Th({ children }) {
  return (
    <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-ink-muted">
      {children}
    </th>
  );
}