// Shared header shell so every admin page (Endpoints, Policies, Alerts,
// Users, Login history) presents the same way: title + one-line
// description on the left, primary action(s) on the right. Keeps pages
// from drifting into "some have a header, some don't" inconsistency.
export default function PageHeader({ title, description, action }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h2 className="text-lg font-semibold text-ink">{title}</h2>
        {description && <p className="text-sm text-ink-muted">{description}</p>}
      </div>
      {action && <div className="flex shrink-0 flex-wrap gap-2">{action}</div>}
    </div>
  );
}