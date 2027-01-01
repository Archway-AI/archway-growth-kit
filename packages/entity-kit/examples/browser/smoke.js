const $ = (id) => document.getElementById(id);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const wide = () => document.documentElement.scrollWidth <= document.documentElement.clientWidth;

export async function runChecks() {
  const click = (id) => $(id).click();
  const results = [];
  const check = (result, name) => {
    if (!result) throw Error(name);
    results.push(name);
  };
  const view = () => {
    click("inspect");
    const str = $("json").textContent;
    $("viewer").close();
    return JSON.parse(str);
  };
  const open = () => {
    click("load");
    click("sample");
  };
  const put = (id, obj) => {
    $(id).value = JSON.stringify(obj);
    $(id).dispatchEvent(new Event("input"));
  };
  check(
    $("explain").textContent.startsWith("12 saved · 13 live") &&
      $("add").checked &&
      $("revise").checked &&
      !$("remove").checked &&
      !$("all").checked &&
      !$("inspect").disabled &&
      !$("download").disabled,
    "first view matches the walkthrough",
  );
  check(wide(), "fits " + innerWidth);
  check($("cue").textContent.includes("Headlamp"), "swap is discoverable");
  check(
    $("rows").tabIndex === 0 &&
      $("rows").role === "rowgroup" &&
      $("rows").querySelector(".row").role === "row",
    "keyboard region and table roles",
  );
  const demo = view();
  check(
    demo.revised[0].id === "prod_123" && demo.added[0].id === "prod_135" && !demo.removed.length,
    "demo references",
  );
  click("remove");
  check(
    $("title").textContent.includes("Same count") && view().removed[0].id === "prod_132",
    "constant-size replacement",
  );
  click("reset");
  click("add");
  click("revise");
  check(view().status === "match" && $("rows").innerText.includes("No differences"), "match");
  click("all");
  check(document.querySelectorAll("#rows .row").length === 12, "show all");
  open();
  check(wide(), "editor fits");
  const a = JSON.parse($("before").value),
    b = JSON.parse($("after").value);
  $("after").value = "[";
  click("compare");
  check($("err").textContent.includes("Live") && $("inputs").open, "invalid JSON");
  check(
    document.activeElement.id === "after" && $("after").getAttribute("aria-invalid") === "true",
    "field error and focus",
  );
  $("inputs").close();
  check(
    $("download").disabled && $("inspect").disabled && !$("pending").hidden,
    "pending edits prevent stale output",
  );
  click("format");
  $("viewer").close();
  click("load");
  check(
    $("after").value === "[" && same(JSON.parse($("before").value), a),
    "draft persists on close",
  );
  put("after", b);
  put("before", { ...a, items: [] });
  click("compare");
  check(
    $("err").textContent.includes("Saved") && $("err").textContent.includes("$.items"),
    "empty",
  );
  const dupe = { ...a, items: [a.items[0], a.items[0]] };
  put("before", dupe);
  click("compare");
  check($("err").textContent.includes(".id"), "duplicate");
  put("before", a);
  click("compare");
  const example = view();
  check(
    example.revised[0].id === "mug" &&
      example.removed[0].id === "lamp" &&
      example.added[0].id === "pack",
    "three-way example",
  );
  click("edit");
  put("after", { ...a, items: a.items.toReversed() });
  click("compare");
  check(view().status === "match", "order independent");
  click("edit");
  const cross = structuredClone(a);
  for (const item of cross.items) item.ref.binding = "different";
  put("after", cross);
  click("compare");
  check(
    $("title").textContent === "Different scopes" &&
      view().added.length === 2 &&
      view().removed.length === 2,
    "binding is part of identity",
  );
  click("edit");
  const spaced = structuredClone(a),
    more = structuredClone(a);
  spaced.items[0].revision = "r 1";
  more.items[0].revision = "r  1";
  put("before", spaced);
  put("after", more);
  click("compare");
  const revs = document.querySelectorAll(".rev");
  check(
    revs[1].innerText.includes("r  1") &&
      revs[0].innerText.includes("r 1") &&
      getComputedStyle(revs[1]).whiteSpace === "pre-wrap",
    "visible revision spaces",
  );
  click("edit");
  $("before").value = "\ufeff" + JSON.stringify(a);
  const invisible = structuredClone(a);
  invisible.items[0].revision = "1\u200b8";
  put("after", invisible);
  click("compare");
  check(!$("inputs").open && view().revised[0].id === "mug", "one leading UTF-8 byte order mark");
  check($("rows").innerText.includes("1\\u200b8"), "visible zero-width revision change");
  click("edit");
  invisible.items[0].revision = "1\u00ad8\u00a0\ufe0f\u{e0100}";
  put("after", invisible);
  click("compare");
  check(
    $("rows").innerText.includes("1\\u00ad8\\u00a0\\ufe0f\\udb40\\udd00"),
    "soft hyphens, nonbreaking spaces and variation selectors",
  );
  click("edit");
  const many = {
    schema: a.schema,
    items: Array.from({ length: 1000 }, (_, i) => ({
      ref: { ...a.items[0].ref, id: "id" + i },
      revision: "1",
    })),
  };
  put("before", many);
  put("after", many);
  click("compare");
  click("all");
  check($("rows").children.length === 1000 && wide(), "1000 items");
  click("edit");
  many.items.push({ ref: { ...a.items[0].ref, id: "extra" }, revision: "2" });
  put("after", many);
  click("compare");
  check($("err").textContent.includes("$.items"), "1001 items");
  click("sample");
  click("compare");
  let blob, filename;
  const make = URL.createObjectURL,
    save = HTMLAnchorElement.prototype.click;
  try {
    URL.createObjectURL = (payload) => {
      blob = payload;
      return make.call(URL, payload);
    };
    HTMLAnchorElement.prototype.click = function () {
      filename = this.download;
    };
    click("download");
  } finally {
    URL.createObjectURL = make;
    HTMLAnchorElement.prototype.click = save;
  }
  check(
    filename === "diff.json" && same(JSON.parse(await blob.text()), example),
    "download contents in memory",
  );
  click("edit");
  $("after").value = "bad";
  $("after").dispatchEvent(new Event("input"));
  $("inputs").close();
  click("discard");
  check(
    !$("download").disabled &&
      !$("inspect").disabled &&
      $("pending").hidden &&
      same(view(), example),
    "discard restores last usable result",
  );
  click("reset");
  check(!$("before").value && !$("after").value && !$("json").textContent, "reset cleared inputs");
  check(
    performance
      .getEntriesByType("resource")
      .every((r) => new URL(r.name).origin === location.origin),
    "no external resources",
  );
  return results;
}
