export default function Modal({ title, onClose, children }) {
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
        className="relative w-full max-w-md rounded-lg bg-white p-6 shadow-xl"
        onMouseDown={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="mb-4 flex items-center justify-between">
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
        {children}
      </div>
    </div>
  );
}