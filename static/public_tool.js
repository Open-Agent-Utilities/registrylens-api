(() => {
  const form = document.querySelector("#checker");
  const domain = document.querySelector("#domain");
  const selector = document.querySelector("#selector");
  const status = document.querySelector("#status");
  const result = document.querySelector("#results");
  const output = document.querySelector("#output");
  const submit = form.querySelector('button[type="submit"]');
  const label = submit.textContent;
  let previous = null;
  let downloadable = null;

  function node(tag, value = "", className) {
    const element = document.createElement(tag);
    element.textContent = value;
    if (className) element.className = className;
    return element;
  }

  function card(grid, title, value, note) {
    const entry = node("div", "", "card");
    entry.append(node("h3", title), node("p", value ?? "Unknown", "value"));
    if (note) entry.append(node("p", note));
    grid.append(entry);
  }

  function date(value, time = false) {
    if (!value) return "Unknown";
    const parsed = new Date(value);
    if (!Number.isFinite(parsed.getTime())) return "Unknown";
    const options = { dateStyle: "medium", timeZone: "UTC" };
    if (time) options.timeStyle = "short";
    return new Intl.DateTimeFormat(undefined, options).format(parsed) + (time ? " UTC" : "");
  }

  function nice(value) {
    return (value || "unknown").replaceAll("_", " ");
  }

  function domainFacts(data) {
    const cards = node("div", "", "evidence");
    const age = Number.isFinite(data.age_days) ? `${data.age_days.toLocaleString()} days` : null;
    const days = data.days_until_expiry;
    const renewal = Number.isFinite(days) ? (days >= 0 ? `${days} days remaining` : `${Math.abs(days)} days past the published date`) : null;
    card(cards, "Current registration", date(data.created_utc), age);
    card(cards, "Published expiry", date(data.expires_utc), renewal);
    card(cards, "Registration status", nice(data.registration_status), data.registrar);
    output.append(cards, node("p", `Source: ${data.source} · Observed ${date(data.observed_at, true)}`, "details"));
  }

  function mailFacts(data, comparison) {
    const cards = node("div", "", "evidence");
    if (data.recommendation) output.append(node("p", data.recommendation.action, "note"));
    if (comparison) {
      output.append(node("p", comparison.changed.length
        ? `Changed since the previous result: ${comparison.changed.join(", ")}.`
        : "The observed DNS records and their statuses match the previous result.", "note"));
    }
    for (const [name, evidence] of Object.entries(data.checks)) {
      card(cards, name.toUpperCase(), nice(evidence.status), evidence.summary);
    }
    output.append(cards);
    const list = node("ul", "", "list");
    for (const [name, evidence] of Object.entries(data.checks)) {
      if (!evidence.records?.length) continue;
      const item = node("li");
      item.append(node("strong", `${name.toUpperCase()} · ${evidence.name}`));
      for (const record of evidence.records) {
        const line = node("div");
        line.append(node("code", record));
        item.append(line);
      }
      list.append(item);
    }
    if (list.childElementCount) output.append(list);
    output.append(node("p", `Source: ${data.source} · Observed ${date(data.observed_at, true)}`, "details"));
  }

  function ctFacts(data) {
    output.append(node("p", data.status === "unknown"
      ? "Certificate Transparency data is temporarily unavailable."
      : `${data.subdomain_observations.length} shown · ${data.unique_subdomains} names in the provider response`,
    "note"));
    if (data.truncated) output.append(node("p", `The result is capped at ${data.limit} names. Export includes the displayed sample.`, "note"));
    if (data.subdomain_observations.length) {
      const area = node("div", "", "table-wrap");
      area.tabIndex = 0;
      area.setAttribute("role", "region");
      area.setAttribute("aria-label", "Scrollable certificate observations");
      const table = node("table");
      table.append(node("caption", "Subdomain observations"));
      const head = node("thead");
      const row = node("tr");
      for (const title of ["Name", "Earliest log entry", "Earliest certificate start", "First seen by EdgeScope"]) {
        const cell = node("th", title);
        cell.scope = "col";
        row.append(cell);
      }
      head.append(row);
      table.append(head);
      const body = node("tbody");
      for (const entry of data.subdomain_observations) {
        const row = node("tr");
        row.append(node("td", entry.subdomain), node("td", date(entry.earliest_ct_entry_utc, true)),
          node("td", date(entry.earliest_cert_not_before_utc, true)),
          node("td", date(entry.first_discovered_by_edgescope_utc, true)));
        body.append(row);
      }
      table.append(body);
      area.append(table);
      output.append(area);
    }
    output.append(node("p", `Source: ${data.timestamp_source} · Observed ${date(data.observed_at, true)}`, "details"));
  }

  function trustFacts(data) {
    const cards = node("div", "", "evidence");
    for (const item of data.findings) {
      const entry = node("div", "", "card");
      entry.append(node("h3", item.label), node("p", nice(item.status), "value"), node("p", item.summary));
      const labels = {
        created_utc: ["Current registration", true], expires_utc: ["Published expiry", true],
        registrar: ["Registrar"], sample_first_year: ["First year in sample"], sample_last_year: ["Last year in sample"],
        sample_count: ["Archive sample size"], public_address_count: ["Public address count"],
        expires: ["Certificate expiry", true], issuer: ["Issuer"], protocol: ["TLS version"],
      };
      for (const [key, [title, asDate]] of Object.entries(labels)) {
        const value = item.evidence?.[key];
        if (value !== null && value !== undefined && value !== "") {
          entry.append(node("p", `${title}: ${asDate ? date(value) : value}`, "details"));
        }
      }
      entry.append(node("p", `${item.source} · ${date(item.observed_at, true)}`, "details"));
      cards.append(entry);
    }
    output.append(node("p", data.summary, "note"), cards);
  }

  function compare(oldResult, latest) {
    if (!oldResult || oldResult.domain !== latest.domain || oldResult.selector !== latest.selector) return null;
    const changed = Object.keys(latest.checks).filter(key => {
      const before = oldResult.checks[key];
      const after = latest.checks[key];
      return before.status !== after.status || before.name !== after.name ||
        JSON.stringify([...before.records].sort()) !== JSON.stringify([...after.records].sort());
    });
    return { previous_observed_at: oldResult.observed_at, changed };
  }

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (submit.disabled) return;
    submit.disabled = true;
    form.setAttribute("aria-busy", "true");
    status.textContent = "Checking public records…";
    result.hidden = true;
    downloadable = null;
    try {
      const body = { domain: domain.value.trim() };
      if (selector) {
        body.selector = selector.value.trim();
        body.refresh = !!previous;
      }
      const response = await fetch(form.dataset.endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(72000),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "The lookup failed. Please try again.");
      output.replaceChildren(node("p", data.domain, "value"));
      let comparison = null;
      if (form.dataset.kind === "registration") domainFacts(data);
      if (form.dataset.kind === "mail") {
        comparison = compare(previous, data);
        mailFacts(data, comparison);
        submit.textContent = "Retest DNS";
      }
      if (form.dataset.kind === "ct") ctFacts(data);
      if (form.dataset.kind === "trust") trustFacts(data);
      downloadable = comparison ? { ...data, retest: comparison } : data;
      const bridge = document.querySelector("#kyb-bridge");
      if (bridge && data.domain) bridge.href = "/?domain=" + encodeURIComponent(data.domain) + "#firewall";
      previous = data;
      status.textContent = "Lookup complete.";
      result.hidden = false;
      result.focus();
    } catch (error) {
      status.textContent = error.name === "TimeoutError" ? "The lookup timed out. Try again shortly."
        : error instanceof SyntaxError ? "The checker could not return a result. Try again shortly." : error.message;
    } finally {
      submit.disabled = false;
      form.removeAttribute("aria-busy");
    }
  });

  for (const element of [domain, selector].filter(Boolean)) {
    element.addEventListener("input", () => { submit.textContent = label; });
  }
  document.querySelector("#example").addEventListener("click", () => {
    domain.value = "example.com";
    if (selector) selector.value = "";
    submit.textContent = label;
    domain.focus();
  });
  document.querySelector("#export").addEventListener("click", () => {
    if (!downloadable) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(downloadable, null, 2) + "\n"], { type: "application/json" }));
    const anchor = node("a");
    anchor.href = url;
    anchor.download = `${form.dataset.kind}-${downloadable.domain}.json`;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
  });
})();
