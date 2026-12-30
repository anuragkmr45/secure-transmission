function appendChild(parent, child) {
  if (child === null || child === undefined || child === false) return;
  if (Array.isArray(child)) {
    child.forEach((item) => appendChild(parent, item));
    return;
  }
  if (typeof child === "string" || typeof child === "number") {
    parent.append(document.createTextNode(String(child)));
    return;
  }
  parent.append(child);
}

export function element(tagName, options = {}, ...children) {
  const node = document.createElement(tagName);
  const {
    className,
    text,
    attributes,
    dataset,
    on,
    ...properties
  } = options;

  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);

  if (attributes) {
    for (const [name, value] of Object.entries(attributes)) {
      if (value === false || value === null || value === undefined) continue;
      node.setAttribute(name, value === true ? "" : String(value));
    }
  }

  if (dataset) {
    for (const [name, value] of Object.entries(dataset)) {
      if (value !== undefined && value !== null) node.dataset[name] = String(value);
    }
  }

  if (on) {
    for (const [eventName, handler] of Object.entries(on)) {
      node.addEventListener(eventName, handler);
    }
  }

  for (const [name, value] of Object.entries(properties)) {
    if (value !== undefined) node[name] = value;
  }

  children.forEach((child) => appendChild(node, child));
  return node;
}

export function clear(node) {
  node.replaceChildren();
  return node;
}

export function setHidden(node, hidden) {
  node.hidden = Boolean(hidden);
}

export function button(label, options = {}) {
  const { className = "button button--secondary", ...rest } = options;
  return element("button", {
    type: "button",
    className,
    text: label,
    ...rest,
  });
}

export function badge(value, tone = "neutral") {
  return element("span", {
    className: `badge badge--${tone}`,
    text: value,
  });
}

export function stateBox(options = {}) {
  const actions = options.action
    ? button(options.action.label, {
        className: options.action.className ?? "button button--secondary",
        on: { click: options.action.onClick },
      })
    : null;
  return element(
    "div",
    {
      className: "state-box",
      attributes: options.busy ? { "aria-busy": "true" } : undefined,
    },
    element(
      "div",
      { className: "state-box__content" },
      element("span", {
        className: "state-box__symbol",
        text: options.symbol ?? "ST",
        attributes: { "aria-hidden": "true" },
      }),
      element(options.headingLevel ?? "h2", { text: options.title ?? "No records" }),
      element("p", { text: options.message ?? "There is nothing to display." }),
      actions,
    ),
  );
}

export function loadingRows(count = 5) {
  const rows = [];
  for (let index = 0; index < count; index += 1) {
    rows.push(
      element(
        "div",
        { className: "skeleton-row", attributes: { "aria-hidden": "true" } },
        element("span", { className: "skeleton" }),
        element("span", { className: "skeleton" }),
        element("span", { className: "skeleton" }),
        element("span", { className: "skeleton" }),
      ),
    );
  }
  return element(
    "div",
    { className: "loading-list", attributes: { "aria-label": "Loading records", "aria-busy": "true" } },
    rows,
  );
}

export function pageHeader({ eyebrow, title, description, actions = [] }) {
  return element(
    "header",
    { className: "page-header" },
    element(
      "div",
      { className: "page-header__intro" },
      element("p", { className: "eyebrow", text: eyebrow }),
      element("h1", { text: title }),
      description ? element("p", { text: description }) : null,
    ),
    actions.length ? element("div", { className: "page-header__actions" }, actions) : null,
  );
}

export function panel(title, body, options = {}) {
  return element(
    "section",
    { className: `panel${options.className ? ` ${options.className}` : ""}` },
    element(
      "header",
      { className: "panel__header" },
      element(options.headingLevel ?? "h2", { text: title }),
      options.headerAction ?? null,
    ),
    element("div", { className: "panel__body" }, body),
    options.footer ? element("footer", { className: "panel__foot", text: options.footer }) : null,
  );
}
