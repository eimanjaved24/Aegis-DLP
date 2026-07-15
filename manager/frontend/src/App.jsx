import { useState } from 'react';
import Dashboard from './components/Dashboard';
import EndpointsTable from './components/EndpointsTable';

const TABS = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'endpoints', label: 'Endpoints' },
];

function App() {
  const [tab, setTab] = useState('dashboard');

  return (
    <div className="min-h-screen bg-slate-100 p-8">
      <div className="mx-auto max-w-6xl">
        <div className="mb-6 flex items-center justify-between">
          <h1 className="text-2xl font-semibold text-slate-900">Aegis DLP Manager</h1>
          <nav className="flex gap-2">
            {TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`rounded-md px-3 py-1.5 text-sm font-medium ${
                  tab === t.id ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
          </nav>
        </div>
        {tab === 'dashboard' ? <Dashboard /> : <EndpointsTable />}
      </div>
    </div>
  );
}

export default App;
