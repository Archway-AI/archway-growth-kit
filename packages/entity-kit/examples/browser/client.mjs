function editPair([a, b]) {
  byId("before").value = pretty(a);
  byId("after").value = pretty(b);
  clearError();
}

function download(obj, name) {
  const url = URL.createObjectURL(new Blob([pretty(obj) + "\n"], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function clearError() {
  byId("err").textContent = "";
  for (const id of ["before", "after"]) {
    byId(id).removeAttribute("aria-invalid");
    byId(id).removeAttribute("aria-describedby");
  }
}

const byId = (id) => document.getElementById(id);
const watch = (id, fn) => byId(id).addEventListener("click", fn);
const pretty = (value) => JSON.stringify(value, null, 2);
const identityOf = (ref) => JSON.stringify([ref.app, ref.binding, ref.kind, ref.id]);
const quoted = (value) =>
  JSON.stringify(value).replace(/[\p{Default_Ignorable_Code_Point}\p{Cf}\p{Z}\u0085]/gu, (c) =>
    c === " "
      ? c
      : c
          .split("")
          .map((unit) => "\\u" + unit.charCodeAt(0).toString(16).padStart(4, "0"))
          .join(""),
  );
const scopeOf = ({ app, binding, kind }) => quoted([app, binding, kind]);
const elem = (tag, content, cn = "") => {
  const e = document.createElement(tag);
  e.textContent = content;
  e.className = cn;
  return e;
};
const toMap = (s) => new Map(s.items.map((item) => [identityOf(item.ref), item]));

export function mount(
  { saved, fresh, compass, samples, demoNames },
  { compareSelection, parseResolvedSelection },
) {
  const labelMap = new Map(demoNames);
  const live = () => {
    const items = (byId("revise").checked ? fresh : saved).items.filter(
      ({ ref }) => !byId("remove").checked || ref.id !== "prod_132",
    );
    if (byId("add").checked) items.push(compass);
    return { schema: saved.schema, items };
  };
  let local, report, shown, saveName;
  let pending = false;
  function markPending(value) {
    pending = value;
    byId("load").textContent = pending ? "Resume editing" : "Compare your JSON";
    byId("pending").hidden = !pending;
    byId("inspect").disabled = byId("download").disabled = pending;
    byId("sample").textContent = pending ? "Replace both with examples" : "Load example pair";
    byId("reset").textContent = pending || local ? "Clear & reset" : "Reset demo";
  }
  for (const side of ["before", "after"])
    byId(side).addEventListener("input", () => {
      if (byId(side).hasAttribute("aria-invalid")) clearError();
      markPending(true);
    });
  const snapshots = () => local ?? [saved, live()];
  function render() {
    const [a, b] = snapshots();
    const old = toMap(a),
      now = toMap(b);
    report = compareSelection(a, b);
    const { added = [], removed = [], revised = [] } = report;
    const unchanged = old.size - removed.length - revised.length;
    const changed = report.status === "changed";
    const savedScope = scopeOf(a.items[0].ref);
    const liveScope = scopeOf(b.items[0].ref);
    const cross = savedScope !== liveScope;
    byId("demo").hidden = !!local;
    byId("custom").hidden = !local;
    byId("type").textContent = local ? "Your JSON" : "Inventory demo";
    byId("cue").textContent = !byId("add").checked
      ? "Select “Compass qualifies” to add a new match to the live query."
      : byId("remove").checked
        ? "Compass joined and Headlamp left. The count stayed at 12."
        : "Select “Headlamp drops out” to compare two lists of 12. Which product took its place?";
    byId("scope").textContent = local
      ? "App, binding, kind\n" +
        (cross ? "Saved " + savedScope + "\nLive " + liveScope : savedScope)
      : "";
    byId("title").textContent = cross
      ? "Different scopes"
      : added.length && added.length === removed.length
        ? "Same count, different records"
        : changed
          ? "Review changes before acting"
          : "The selections match";
    byId("explain").textContent =
      old.size +
      " saved · " +
      now.size +
      " live · " +
      (cross
        ? "Records in different scopes have distinct identities."
        : changed
          ? local
            ? "Check the changed references and revisions."
            : "The original draft stays fixed."
          : "Same references and revisions. Order is ignored.");
    const stats = [
      ["Unchanged", unchanged],
      ["Added", added.length],
      ["Removed", removed.length],
      ["Revised", revised.length],
    ];
    byId("counts").replaceChildren(
      ...stats.map(([label, n]) => {
        const card = elem("div", "");
        card.append(elem("strong", n), elem("span", label));
        return card;
      }),
    );
    const changes = new Map();
    for (const [kind, refs] of [
      ["Revised", revised],
      ["Added", added],
      ["Removed", removed],
    ])
      for (const ref of refs) changes.set(identityOf(ref), kind);
    if (byId("all").checked)
      for (const key of old.keys()) if (!changes.has(key)) changes.set(key, "Same");
    const fragment = document.createDocumentFragment();
    for (const [key, kind] of changes) {
      const prev = old.get(key),
        next = now.get(key),
        ref = (prev ?? next).ref;
      const row = elem("div", "", "row");
      row.setAttribute("role", "row");
      const title = elem("div", "");
      title.setAttribute("role", "rowheader");
      const label = local ? ref.id : labelMap.get(ref.id);
      title.append(
        elem("strong", local ? quoted(label) : label),
        elem("small", local ? scopeOf(ref) : ref.id),
      );
      row.append(title);
      for (const [caption, record] of [
        ["Saved", prev],
        ["Live", next],
      ]) {
        const cell = elem(
          "div",
          record ? (local ? quoted(record.revision) : record.revision) : "—",
          "rev",
        );
        cell.setAttribute("role", "cell");
        if (!record) cell.setAttribute("aria-label", "Absent");
        cell.dataset.label = caption;
        row.append(cell);
      }
      const pill = elem("div", "");
      pill.setAttribute("role", "cell");
      pill.append(elem("span", kind, "pill " + kind.toLowerCase()));
      row.append(pill);
      fragment.append(row);
    }
    if (!changes.size) {
      const empty = elem("div", "");
      empty.setAttribute("role", "row");
      const message = elem(
        "div",
        "No differences. Include unchanged to see every record.",
        "blank",
      );
      message.setAttribute("role", "cell");
      message.setAttribute("aria-colspan", "4");
      empty.append(message);
      fragment.append(empty);
    }
    byId("rows").replaceChildren(fragment);
    byId("rows").scrollTop = 0;
  }
  for (const id of ["add", "remove", "revise", "all"]) byId(id).addEventListener("change", render);
  watch("reset", () => {
    local = null;
    markPending(false);
    clearError();
    for (const id of ["add", "remove", "revise", "all"])
      byId(id).checked = id === "add" || id === "revise";
    for (const id of ["before", "after", "json", "scope"]) {
      byId(id).textContent = "";
      if (id === "before" || id === "after") byId(id).value = "";
    }
    shown = null;
    render();
  });
  function openEditor() {
    if (!pending) editPair(snapshots());
    byId("inputs").showModal();
  }
  watch("load", openEditor);
  watch("edit", openEditor);
  watch("discard", () => {
    editPair(snapshots());
    markPending(false);
    byId("load").focus();
  });
  watch("sample", () => {
    editPair(samples);
    markPending(true);
  });
  function readInput(id, side) {
    let value;
    try {
      value = JSON.parse(byId(id).value.replace(/^\ufeff/u, ""));
    } catch {
      throw Error(side + " selection isn’t valid JSON. Check quotes, commas and brackets.");
    }
    try {
      return parseResolvedSelection(value);
    } catch (e) {
      throw Error(
        side +
          " selection failed at " +
          e.message +
          ". Use one scope, unique IDs, nonempty string revisions and 1–1,000 items.",
        { cause: e },
      );
    }
  }
  watch("compare", () => {
    clearError();
    let field = byId("before");
    try {
      const a = readInput(field.id, "Saved");
      field = byId("after");
      const b = readInput(field.id, "Live");
      local = [a, b];
    } catch (e) {
      markPending(true);
      byId("err").textContent = e.message;
      field.setAttribute("aria-invalid", "true");
      field.setAttribute("aria-describedby", "err");
      field.focus();
      return;
    }
    markPending(false);
    byId("inputs").close();
    byId("all").checked = false;
    render();
  });
  for (const node of document.querySelectorAll("[data-close]"))
    node.addEventListener("click", () => node.closest("dialog").close());
  function show(title, text, value, name) {
    shown = value;
    saveName = name;
    byId("vtitle").textContent = title;
    byId("vtext").textContent = text;
    byId("json").textContent = pretty(value);
    byId("viewer").showModal();
    byId("json").scrollTop = 0;
  }
  watch("inspect", () =>
    show(
      "Diff JSON",
      "The diff includes record identifiers. You can find the revisions in the snapshots and comparison table.",
      report,
      "diff.json",
    ),
  );
  watch("format", () =>
    show(
      "Input format & limits",
      "Each snapshot uses one app, binding and kind. Keep IDs and revisions as strings of 1–256 characters with no outer spaces or ASCII controls. Each ID must occur once. Use complete reads. Empty, partial or inaccessible reads cannot establish deletion. This tool cannot check access, issue approvals or perform writes.",
      samples[0],
      "sample.json",
    ),
  );
  watch("select", () => {
    const range = document.createRange();
    range.selectNodeContents(byId("json"));
    const selection = getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  });
  watch("save", () => download(shown, saveName));
  watch("download", () => download(report, "diff.json"));
  markPending(false);
  render();
}
