import { useEffect, useState } from 'react';
import { listUsers, updateUserRole } from '../lib/api';
import { useAuth } from '../hooks/useAuth';

const ROLES = ['super_admin', 'admin', 'auditor', 'read_only'];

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

  if (loading) return <p className="p-6 text-slate-500">Loading users...</p>;
  if (error) return <p className="p-6 text-red-600">Failed to load users: {error}</p>;

  return (
    <div className="space-y-3">
      {actionError && <p className="text-sm text-red-600">{actionError}</p>}
      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Email</Th>
              <Th>Role</Th>
              <Th>Joined</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {users.map((u) => (
              <tr key={u.id} className="hover:bg-slate-50">
                <td className="whitespace-nowrap px-4 py-3 font-medium text-slate-900">
                  {u.email}
                  {u.id === user.id && <span className="ml-2 text-xs text-slate-400">(you)</span>}
                </td>
                <td className="whitespace-nowrap px-4 py-3">
                  <select
                    value={u.role}
                    disabled={u.id === user.id}
                    onChange={(e) => handleRoleChange(u.id, e.target.value)}
                    className="rounded-md border border-slate-300 px-2 py-1 text-sm disabled:opacity-50"
                  >
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-slate-600">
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
    <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
      {children}
    </th>
  );
}
