/** Builds an element from text only, so nothing pasted is ever treated as HTML. */
export function el(tag: string, props: { class?: string; text?: string } = {}, ...children: (Node | string)[]): HTMLElement {
  const node = document.createElement(tag);
  if (props.class) node.className = props.class;
  if (props.text !== undefined) node.textContent = props.text;
  node.append(...children);
  return node;
}

export function button(text: string, name: string, onClick: () => void): HTMLButtonElement {
  const node = el("button", { class: name, text }) as HTMLButtonElement;
  node.type = "button";
  node.addEventListener("click", onClick);
  return node;
}
