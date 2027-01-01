// A challenge can outlive the modal underneath it during a route change.
let locks = 0;
let previous;

export function lockBodyScroll() {
  const { style } = document.body;
  if (locks++ === 0) {
    previous = style.overflow;
    style.overflow = 'hidden';
  }
  return () => {
    if (--locks === 0) style.overflow = previous;
  };
}
