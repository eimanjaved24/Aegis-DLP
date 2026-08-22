import { useState } from 'react';
import { Mail, Webhook, Monitor } from 'lucide-react';
import Modal from './Modal';
import { createNotificationChannel, updateNotificationChannel } from '../lib/api';

const CHANNEL_TYPES = [
  { value: 'email', label: 'Email', icon: Mail, description: 'Sends via an SMTP server you configure.' },
  { value: 'webhook', label: 'Webhook', icon: Webhook, description: 'Posts JSON to a URL -- point it at a Slack or Teams incoming webhook to use either.' },
  { value: 'desktop', label: 'Desktop', icon: Monitor, description: 'Browser notification for anyone with the console open. No setup needed.' },
];

function emptyConfigForType(type) {
  if (type === 'email') {
    return { smtp_host: '', smtp_port: '587', smtp_user: '', smtp_password: '', from_address: '', to_address: '', use_tls: true };
  }
  if (type === 'webhook') {
    return { url: '' };
  }
  return {};
}

export default function ChannelFormModal({ channel, onClose, onSaved }) {
  const isEdit = Boolean(channel);
  const [type, setType] = useState(channel?.type || 'email');
  const [name, setName] = useState(channel?.name || '');
  const [config, setConfig] = useState(channel?.config || emptyConfigForType(channel?.type || 'email'));
  const [enabled, setEnabled] = useState(channel ? channel.enabled : true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  function handleTypeSelect(nextType) {
    setType(nextType);
    setConfig(emptyConfigForType(nextType));
  }

  function setField(key, value) {
    setConfig((current) => ({ ...current, [key]: value }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError(null);

    if (type === 'email' && (!config.smtp_host || !config.smtp_port || !config.from_address || !config.to_address)) {
      setError('SMTP host, port, from address, and to address are all required.');
      return;
    }
    if (type === 'email') {
      const portNumber = Number(config.smtp_port);
      if (!Number.isInteger(portNumber) || portNumber <= 0 || portNumber > 65535) {
        setError('Port must be a single number, e.g. 587 -- not a list like "587, 465, or 2525".');
        return;
      }
    }
    if (type === 'webhook' && !config.url) {
      setError('A webhook URL is required.');
      return;
    }

    setSubmitting(true);
    try {
      if (isEdit) {
        await updateNotificationChannel(channel.id, { name: name.trim(), config, enabled });
      } else {
        await createNotificationChannel({ type, name: name.trim(), config, enabled });
      }
      // Close first -- the modal closing should never depend on what the
      // parent's reload does. If onSaved() were to throw or hang, we don't
      // want that to leave this dialog stuck open.
      onClose();
      onSaved?.();
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  return (
    <Modal title={isEdit ? 'Edit channel' : 'Add channel'} onClose={onClose}>
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <span className="mb-1.5 block text-sm font-medium text-slate-700">Type</span>
          <div className="grid grid-cols-3 gap-2">
            {CHANNEL_TYPES.map((t) => {
              const Icon = t.icon;
              const selected = type === t.value;
              return (
                <button
                  key={t.value}
                  type="button"
                  disabled={isEdit}
                  onClick={() => handleTypeSelect(t.value)}
                  className={`flex flex-col items-center gap-1.5 rounded-md border px-2 py-3 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
                    selected ? 'border-slate-900 bg-slate-900 text-white' : 'border-slate-300 text-slate-600 hover:border-slate-400'
                  }`}
                >
                  <Icon size={18} strokeWidth={1.75} />
                  {t.label}
                </button>
              );
            })}
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            {CHANNEL_TYPES.find((t) => t.value === type)?.description}
            {isEdit && ' Type can\'t be changed after creation -- delete and re-add instead.'}
          </p>
        </div>

        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Name</label>
          <input
            autoFocus
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={type === 'email' ? 'e.g. Security team email' : type === 'webhook' ? 'e.g. #security-alerts Slack' : 'e.g. Console toast'}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          />
        </div>

        {type === 'email' && (
          <div className="space-y-3 rounded-md border border-slate-200 p-3">
            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2">
                <label className="mb-1 block text-xs font-medium text-slate-700">SMTP host</label>
                <input
                  required
                  value={config.smtp_host || ''}
                  onChange={(e) => setField('smtp_host', e.target.value)}
                  placeholder="smtp.example.com"
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-sm"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">Port</label>
                <input
                  required
                  value={config.smtp_port || ''}
                  onChange={(e) => setField('smtp_port', e.target.value)}
                  placeholder="587"
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-sm"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">SMTP username</label>
                <input
                  value={config.smtp_user || ''}
                  onChange={(e) => setField('smtp_user', e.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-sm"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">SMTP password</label>
                <input
                  type="password"
                  value={config.smtp_password || ''}
                  onChange={(e) => setField('smtp_password', e.target.value)}
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-sm"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">From address</label>
                <input
                  required
                  type="email"
                  value={config.from_address || ''}
                  onChange={(e) => setField('from_address', e.target.value)}
                  placeholder="alerts@company.com"
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-sm"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">To address</label>
                <input
                  required
                  type="email"
                  value={config.to_address || ''}
                  onChange={(e) => setField('to_address', e.target.value)}
                  placeholder="security@company.com"
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-sm"
                />
              </div>
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-600">
              <input
                type="checkbox"
                checked={config.use_tls !== false}
                onChange={(e) => setField('use_tls', e.target.checked)}
              />
              Use TLS (leave on unless your SMTP provider tells you otherwise)
            </label>
            <p className="text-xs text-slate-400">
              One recipient per channel -- add another channel to notify a second address.
            </p>
          </div>
        )}

        {type === 'webhook' && (
          <div className="rounded-md border border-slate-200 p-3">
            <label className="mb-1 block text-xs font-medium text-slate-700">Webhook URL</label>
            <input
              required
              type="url"
              value={config.url || ''}
              onChange={(e) => setField('url', e.target.value)}
              placeholder="https://hooks.slack.com/services/..."
              className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-sm"
            />
            <p className="mt-1.5 text-xs text-slate-400">
              A Slack or Teams incoming-webhook URL works directly -- no separate integration needed.
            </p>
          </div>
        )}

        {type === 'desktop' && (
          <p className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-500">
            Anyone signed into this console with the tab open will see a browser notification. Nothing to
            configure.
          </p>
        )}

        <label className="flex items-center justify-between text-sm text-slate-700">
          Enabled
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="h-4 w-4" />
        </label>

        {error && <p className="text-sm text-red-600">{error}</p>}
        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
        >
          {submitting ? 'Saving...' : isEdit ? 'Save changes' : 'Add channel'}
        </button>
      </form>
    </Modal>
  );
}