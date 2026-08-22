import { useEffect, useState } from 'react';
import {
  Mail,
  Webhook,
  Monitor,
  Plus,
  Pencil,
  Trash2,
  Check,
  X,
  Loader2,
} from 'lucide-react';

import ChannelFormModal from './ChannelFormModal';
import AgentUpdatesSection from './AgentUpdatesSection';
import Toggle from './Toggle';

import {
  fetchNotificationChannels,
  fetchNotificationRules,
  deleteNotificationChannel,
  updateNotificationChannel,
  testNotificationChannel,
  createNotificationRule,
  deleteNotificationRule,
} from '../lib/api';

const CHANNEL_ICONS = {
  email: Mail,
  webhook: Webhook,
  desktop: Monitor,
};

// Descriptions checked against what actually creates each alert type.
const ALERT_TYPES = [
  {
    value: 'incident_created',
    label: 'Incident created',
    description:
      'A printing or browser-upload policy violation escalates to an incident.',
  },
  {
    value: 'agent_offline',
    label: 'Endpoint offline',
    description:
      'An enrolled endpoint stops sending heartbeats.',
  },
  {
    value: 'policy_changed',
    label: 'Policy changed',
    description:
      'An admin creates or edits a policy.',
  },
];

export default function NotificationsPage() {
  const [channels, setChannels] = useState([]);
  const [rules, setRules] = useState([]);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const [error, setError] = useState(null);
  const [actionError, setActionError] = useState(null);

  const [showForm, setShowForm] = useState(false);
  const [editingChannel, setEditingChannel] = useState(null);

  async function load({ background = false } = {}) {
    if (background) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }

    setError(null);

    try {
      const [channelsData, rulesData] = await Promise.all([
        fetchNotificationChannels(),
        fetchNotificationRules(),
      ]);

      setChannels(channelsData);
      setRules(rulesData);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  function reload() {
    return load({ background: true });
  }

  // Close the channel modal completely.
  function handleCloseForm() {
    setShowForm(false);
    setEditingChannel(null);
  }

  function handleAddChannel() {
    setEditingChannel(null);
    setShowForm(true);
  }

  function handleEditChannel(channel) {
    setEditingChannel(channel);
    setShowForm(true);
  }

  async function handleDeleteChannel(channel) {
    if (
      !window.confirm(
        `Delete "${channel.name}"? Any alert routed through it will stop being sent.`
      )
    ) {
      return;
    }

    setActionError(null);

    try {
      await deleteNotificationChannel(channel.id);
      await load();
    } catch (err) {
      setActionError(err.message);
    }
  }

  async function handleToggleChannel(channel, enabled) {
    setActionError(null);

    setChannels((current) =>
      current.map((c) =>
        c.id === channel.id
          ? { ...c, enabled }
          : c
      )
    );

    try {
      await updateNotificationChannel(channel.id, { enabled });
    } catch (err) {
      setActionError(err.message);
      await load();
    }
  }

  async function handleAddRoute(alertType, channelId) {
    setActionError(null);

    try {
      await createNotificationRule(alertType, channelId);
      await load();
    } catch (err) {
      setActionError(err.message);
    }
  }

  async function handleRemoveRoute(rule) {
    setActionError(null);

    try {
      await deleteNotificationRule(rule.id);
      await load();
    } catch (err) {
      setActionError(err.message);
    }
  }

  if (loading) {
    return (
      <p className="p-6 text-slate-500">
        Loading notification settings...
      </p>
    );
  }

  if (error) {
    return (
      <p className="p-6 text-red-600">
        Failed to load notification settings: {error}
      </p>
    );
  }

  return (
    <div className="space-y-8">
      {/* Page header */}
      <div>
        <h2 className="mb-1 text-lg font-semibold text-slate-900">
          Updates &amp; notifications
        </h2>

        <p className="text-sm text-slate-500">
          Roll out agent builds and choose which alerts should page a
          channel instead of waiting to be noticed.
        </p>
      </div>

      {/* Action error */}
      {actionError && (
        <p className="text-sm text-red-600">
          {actionError}
        </p>
      )}

      {/* Agent updates */}
      <AgentUpdatesSection />

      {/* Channels */}
      <section>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wide text-slate-500">
          Channels
        </h3>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {channels.map((channel) => (
            <ChannelCard
              key={channel.id}
              channel={channel}
              onEdit={() => handleEditChannel(channel)}
              onDelete={() => handleDeleteChannel(channel)}
              onToggle={(enabled) =>
                handleToggleChannel(channel, enabled)
              }
            />
          ))}

          {/* Add channel button */}
          <button
            type="button"
            onClick={handleAddChannel}
            className="flex min-h-[9.5rem] flex-col items-center justify-center gap-1.5 rounded-lg border-2 border-dashed border-slate-300 text-sm font-medium text-slate-500 transition-colors hover:border-slate-400 hover:text-slate-700"
          >
            <Plus size={18} />
            Add channel
          </button>
        </div>
      </section>

      {/* Alert routing */}
      <section>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wide text-slate-500">
          Alert routing
        </h3>

        <div className="space-y-3">
          {ALERT_TYPES.map((alertType) => (
            <RoutingRow
              key={alertType.value}
              alertType={alertType}
              rules={rules.filter(
                (r) => r.alert_type === alertType.value
              )}
              channels={channels}
              onAddRoute={(channelId) =>
                handleAddRoute(
                  alertType.value,
                  channelId
                )
              }
              onRemoveRoute={handleRemoveRoute}
            />
          ))}
        </div>
      </section>

      {/* Channel modal */}
      {showForm && (
        <ChannelFormModal
          channel={editingChannel}
          onClose={handleCloseForm}
          onSaved={reload}
        />
      )}

      {/* Background refresh indicator */}
      {refreshing && (
        <div className="fixed bottom-4 right-4 rounded-md bg-white px-3 py-2 text-xs text-slate-500 shadow">
          Updating...
        </div>
      )}
    </div>
  );
}


/* ============================================================
   CHANNEL SUMMARY
   ============================================================ */

function channelSummary(channel) {
  if (channel.type === 'email') {
    return `→ ${
      channel.config?.to_address || 'no recipient set'
    }`;
  }

  if (channel.type === 'webhook') {
    try {
      return `→ ${new URL(channel.config.url).hostname}`;
    } catch {
      return '→ invalid URL';
    }
  }

  return 'Browser notification -- nothing to configure';
}


/* ============================================================
   CHANNEL CARD
   ============================================================ */

function ChannelCard({
  channel,
  onEdit,
  onDelete,
  onToggle,
}) {
  const Icon =
    CHANNEL_ICONS[channel.type] || Mail;

  const [testState, setTestState] =
    useState('idle');

  const [testMessage, setTestMessage] =
    useState('');

  async function handleTest() {
    setTestState('testing');
    setTestMessage('');

    try {
      const result =
        await testNotificationChannel(
          channel.id
        );

      setTestState(
        result.success
          ? 'success'
          : 'error'
      );

      if (!result.success) {
        setTestMessage(
          result.error || 'Send failed.'
        );
      }
    } catch (err) {
      setTestState('error');
      setTestMessage(err.message);
    } finally {
      setTimeout(
        () => setTestState('idle'),
        4000
      );
    }
  }

  return (
    <div className="flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-4">
      <div>
        <div className="mb-2 flex items-start justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md bg-slate-100 text-slate-600">
              <Icon
                size={17}
                strokeWidth={1.75}
              />
            </span>

            <div className="min-w-0">
              <p className="truncate text-sm font-medium text-slate-900">
                {channel.name}
              </p>

              <p className="text-xs uppercase tracking-wide text-slate-400">
                {channel.type}
              </p>
            </div>
          </div>

          <Toggle
            checked={channel.enabled}
            onChange={onToggle}
            label={`Enable ${channel.name}`}
          />
        </div>

        <p className="truncate text-xs text-slate-500">
          {channelSummary(channel)}
        </p>
      </div>

      <div className="mt-3 border-t border-slate-100 pt-3">
        <div className="flex items-center justify-between">
          <button
            type="button"
            onClick={handleTest}
            disabled={
              testState === 'testing'
            }
            className="flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 disabled:opacity-60"
          >
            {testState === 'idle' &&
              'Send test'}

            {testState === 'testing' && (
              <>
                <Loader2
                  size={13}
                  className="animate-spin"
                />
                Sending...
              </>
            )}

            {testState === 'success' && (
              <span className="flex items-center gap-1 text-green-700">
                <Check size={13} />
                Sent
              </span>
            )}

            {testState === 'error' && (
              <span className="flex items-center gap-1 text-red-600">
                <X size={13} />
                Failed
              </span>
            )}
          </button>

          <div className="flex gap-2.5">
            <button
              type="button"
              onClick={onEdit}
              aria-label={`Edit ${channel.name}`}
              className="text-slate-400 hover:text-slate-700"
            >
              <Pencil size={14} />
            </button>

            <button
              type="button"
              onClick={onDelete}
              aria-label={`Delete ${channel.name}`}
              className="text-slate-400 hover:text-red-600"
            >
              <Trash2 size={14} />
            </button>
          </div>
        </div>

        {testState === 'error' &&
          testMessage && (
            <p className="mt-1.5 text-xs text-red-600">
              {testMessage}
            </p>
          )}
      </div>
    </div>
  );
}


/* ============================================================
   ROUTING ROW
   ============================================================ */

function RoutingRow({
  alertType,
  rules,
  channels,
  onAddRoute,
  onRemoveRoute,
}) {
  const [
    selectedChannelId,
    setSelectedChannelId,
  ] = useState('');

  const routedChannelIds =
    new Set(
      rules.map(
        (r) => r.channel_id
      )
    );

  const availableChannels =
    channels.filter(
      (c) =>
        !routedChannelIds.has(c.id)
    );

  function handleAdd() {
    if (!selectedChannelId) {
      return;
    }

    onAddRoute(
      selectedChannelId
    );

    setSelectedChannelId('');
  }

  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4">
      <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <p className="text-sm font-medium text-slate-900">
          {alertType.label}
        </p>

        <p className="text-xs text-slate-400">
          {alertType.description}
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        {rules.length === 0 && (
          <span className="text-xs text-slate-400">
            Not routed to any channel yet.
          </span>
        )}

        {rules.map((rule) => {
          const channel =
            rule.notification_channels;

          const Icon =
            CHANNEL_ICONS[
              channel?.type
            ] || Mail;

          return (
            <span
              key={rule.id}
              className="inline-flex items-center gap-1.5 rounded-full bg-slate-100 py-1 pl-2.5 pr-1.5 text-xs font-medium text-slate-700"
            >
              <Icon
                size={12}
                strokeWidth={2}
              />

              {channel?.name ||
                'Unknown channel'}

              <button
                type="button"
                onClick={() =>
                  onRemoveRoute(rule)
                }
                aria-label={`Stop routing ${alertType.label} to ${channel?.name}`}
                className="text-slate-400 hover:text-slate-700"
              >
                <X size={12} />
              </button>
            </span>
          );
        })}

        {availableChannels.length >
          0 && (
            <div className="flex items-center gap-1.5 rounded-full border border-dashed border-slate-300 py-1 pl-2.5 pr-1.5">
              <select
                value={
                  selectedChannelId
                }
                onChange={(e) =>
                  setSelectedChannelId(
                    e.target.value
                  )
                }
                className="bg-transparent text-xs text-slate-500 outline-none"
              >
                <option value="">
                  + Route to...
                </option>

                {availableChannels.map(
                  (c) => (
                    <option
                      key={c.id}
                      value={c.id}
                    >
                      {c.name}
                    </option>
                  )
                )}
              </select>

              {selectedChannelId && (
                <button
                  type="button"
                  onClick={handleAdd}
                  className="text-xs font-medium text-slate-900 hover:underline"
                >
                  Add
                </button>
              )}
            </div>
          )}

        {channels.length === 0 && (
          <span className="text-xs text-slate-400">
            Add a channel above first.
          </span>
        )}
      </div>
    </div>
  );
}