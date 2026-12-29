/**
 * TC-27 busboy echo backend (:3000)
 *
 * Parses multipart/form-data with busboy (same parser as Next.js/Vercel).
 * Returns parsed fields, raw body hex, and headers so the probe can verify
 * what the backend actually received after WAF inspection.
 */
const http = require("http");
const { Readable } = require("stream");
const busboy = require("busboy");

function respond(res, payload) {
  const body = Buffer.from(JSON.stringify(payload, null, 2), "utf-8");
  res.writeHead(200, {
    "Content-Type": "application/json",
    "Content-Length": String(body.length),
    "X-TC27-Backend": "busboy-echo",
  });
  res.end(body);
}

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const rawBody = Buffer.concat(chunks);
    const contentType = req.headers["content-type"] || "";
    const parsedUrl = new URL(req.url, "http://local.invalid");

    const base = {
      method: req.method,
      path: req.url,
      parsed_path: parsedUrl.pathname,
      query_pairs: [...parsedUrl.searchParams.entries()],
      headers: req.headers,
      raw_body_hex: rawBody.toString("hex"),
      raw_body_bytes: rawBody.length,
      parser: "busboy",
    };

    // TC-28 uses a side-effect-free handler. Keep parsing and consumption separate.
    if (!contentType.includes("multipart/form-data") &&
        (parsedUrl.pathname === "/search" || parsedUrl.pathname === "/tc28/consume" ||
         parsedUrl.pathname === "/tc28/no-consume")) {
      const parameter = req.headers["x-tc28-parameter"] || "term";
      const values = parsedUrl.searchParams.getAll(parameter);
      const consumes = parsedUrl.pathname !== "/tc28/no-consume";
      const state = !consumes ? "not-consumed" : values.length === 0 ? "absent" :
        values[0] === "" ? "empty" : values.length > 1 ? "multiple" : "value";
      return respond(res, {
        ...base, parsed_fields: {},
        request_id: req.headers["x-tc28-request-id"] || null,
        raw_request_target: req.url,
        selected_parameter: parameter,
        consumed_value: consumes && values.length ? values[0] : null,
        consumption_policy: "first-value",
        handler_id: parsedUrl.pathname,
        consumption_state: state,
        consumption_confirmed: consumes && values.length > 0,
        evidence_source: "tc28-handler",
      });
    }

    if (req.method !== "POST" || !contentType.includes("multipart/form-data")) {
      return respond(res, { ...base, parsed_fields: {} });
    }

    const fields = {};
    let parseError = null;

    try {
      const bb = busboy({ headers: req.headers, defParamCharset: "utf8" });

      bb.on("field", (name, value, info) => {
        // store raw value + encoding info so we can see what busboy decoded
        fields[name] = value;
        if (info && info.encoding && info.encoding !== "7bit") {
          fields[`${name}__encoding`] = info.encoding;
        }
        if (info && info.mimeType && info.mimeType !== "text/plain") {
          fields[`${name}__mime`] = info.mimeType;
        }
      });

      bb.on("finish", () => {
        const result = { ...base, parsed_fields: fields };
        if (parseError) result.parse_error = parseError;
        respond(res, result);
      });

      bb.on("error", (err) => {
        respond(res, { ...base, parsed_fields: fields, parse_error: err.message });
      });

      const readable = new Readable();
      readable.push(rawBody);
      readable.push(null);
      readable.pipe(bb);
    } catch (err) {
      respond(res, { ...base, parsed_fields: {}, parse_error: err.message });
    }
  });
});

const port = parseInt(process.env.PORT || "3000", 10);
server.listen(port, "0.0.0.0", () => {
  console.log(`TC-27 busboy echo backend listening on :${port}`);
});
