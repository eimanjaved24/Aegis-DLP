import EndpointsTable from './components/EndpointsTable';

function App() {
  return (
    <div className="min-h-screen bg-slate-100 p-8">
      <div className="mx-auto max-w-5xl">
        <h1 className="mb-6 text-2xl font-semibold text-slate-900">Endpoints</h1>
        <EndpointsTable />
      </div>
    </div>
  );
}

export default App;
