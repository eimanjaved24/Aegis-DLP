export default function Modal({ title, onClose, children, wide = false }) {
  function handleClose(e) {
    e.preventDefault();
    e.stopPropagation();

    if (typeof onClose === 'function') {
      onClose();
    }
  }

  function handleBackdropMouseDown(e) {
    // Only close when clicking the dark background,
    // not when clicking inside the modal.
    if (e.target === e.currentTarget) {
      handleClose(e);
    }
  }

  return (
    <div
      className="fixed inset-0 z-[9999] flex items-center justify-center bg-slate-900/40 p-4"
      role="dialog"
      aria-modal="true"
      onMouseDown={handleBackdropMouseDown}
    >
      <div
        className={`relative flex max-h-[90vh] w-full flex-col rounded-lg bg-white shadow-xl ${wide ? 'max-w-4xl' : 'max-w-md'}`}
        onMouseDown={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-100 p-6 pb-4">
          <h2 className="text-lg font-semibold text-slate-900">
            {title}
          </h2>

          <button
            type="button"
            aria-label="Close"
            onMouseDown={(e) => e.stopPropagation()}
            onClick={handleClose}
            className="relative z-10 flex h-7 w-7 items-center justify-center rounded-md text-slate-400 transition hover:bg-slate-100 hover:text-slate-700 focus:outline-none focus:ring-2 focus:ring-slate-300"
          >
            ✕
          </button>
        </div>

        {/* Modal content */}
        <div className="overflow-y-auto p-6 pt-4">
          {children}
        </div>
      </div>
    </div>
  );
}