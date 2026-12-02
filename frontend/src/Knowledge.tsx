import { useState } from "react";
import { api, apiUrl, useData } from "./api";
import { Allow, roles } from "./Permissions";
import { Panel, State, Title } from "./ui";
import { Form, JsonFacts } from "./forms";
type Doc = {
  id: number;
  name: string;
  classification: string;
  collection: string;
  version: number;
  owner_id: number;
  allowed_users?: number[];
  allowed_roles?: string[];
};
type Citation = {
  document_id: number;
  name: string;
  version: number;
  chunk: number;
  excerpt: string;
};
function Citations({ rows }: { rows: Citation[] }) {
  return rows.length ? (
    <>
      {rows.map((c) => (
        <blockquote key={c.document_id + "-" + c.chunk}>
          <b>
            {c.name} · v{c.version} · passage {c.chunk + 1}
          </b>
          <p>{c.excerpt}</p>
        </blockquote>
      ))}
    </>
  ) : (
    <p>No matching authorized passages.</p>
  );
}
export function Knowledge({ userId }: { userId: number }) {
  const { data, error, reload } = useData<Doc[]>("/knowledge/documents");
  const [results, search] = useState<Citation[] | null>(null),
    [preview, show] = useState("");
  const refresh = () => {
    search(null);
    show("");
    reload();
  };
  return (
    <>
      <Title
        name="Knowledge base"
        description="Search documents available to your workspace membership."
      />
      <Panel title="Search">
        <Form
          label="Search documents"
          submit={async (f) => {
            search(null);
            search(
              await api(
                "/knowledge/search?q=" + encodeURIComponent(String(f.get("q"))),
              ),
            );
          }}
        >
          <label>
            Search terms
            <input name="q" required maxLength={500} />
          </label>
        </Form>
        {results && <Citations rows={results} />}
      </Panel>
      <Allow permission="documents.manage">
        <Panel title="Upload document">
          <Form
            label="Index document"
            onDone={refresh}
            submit={(f) => {
              const file = f.get("file") as File;
              return api(
                "/knowledge/documents?name=" +
                  encodeURIComponent(file.name) +
                  "&collection=" +
                  encodeURIComponent(String(f.get("collection"))),
                "POST",
                file,
              );
            }}
          >
            <label>
              Collection
              <input
                name="collection"
                defaultValue="General"
                required
                maxLength={100}
              />
            </label>
            <label>
              File (up to 512 KiB)
              <input
                name="file"
                type="file"
                accept=".txt,.md,.pdf,.docx"
                required
              />
            </label>
          </Form>
        </Panel>
      </Allow>
      <Panel title="Documents">
        {data ? (
          data.length ? (
            data.map((d) => (
              <details key={d.id + "-" + d.version}>
                <summary>
                  {d.name} · {d.collection} · {d.classification} · v{d.version}
                </summary>
                <Form
                  label="Read document"
                  submit={async () => {
                    show("");
                    show(
                      (
                        await api<{ text: string }>(
                          "/knowledge/documents/" + d.id,
                        )
                      ).text,
                    );
                  }}
                >
                  {null}
                </Form>
                {d.owner_id === userId && (
                  <Allow permission="documents.manage">
                    <Form
                      label="Update access"
                      onDone={refresh}
                      submit={(f) =>
                        api("/knowledge/documents/" + d.id + "/access", "PUT", {
                          version: d.version,
                          classification: f.get("classification"),
                          roles: f.getAll("roles"),
                          users: String(f.get("users"))
                            .split(",")
                            .map((x) => x.trim())
                            .filter(Boolean)
                            .map(Number),
                        })
                      }
                    >
                      <label>
                        Classification
                        <select
                          name="classification"
                          defaultValue={d.classification}
                        >
                          {[
                            "restricted",
                            "confidential",
                            "internal",
                            "public",
                          ].map((v) => (
                            <option key={v}>{v}</option>
                          ))}
                        </select>
                      </label>
                      <label>
                        Allowed workspace roles
                        <select
                          multiple
                          name="roles"
                          defaultValue={d.allowed_roles || []}
                        >
                          {roles.map((v) => (
                            <option key={v}>{v}</option>
                          ))}
                        </select>
                      </label>
                      <label>
                        Allowed workspace user IDs (comma-separated)
                        <input
                          name="users"
                          defaultValue={d.allowed_users?.join(", ")}
                        />
                      </label>
                    </Form>
                    <Form
                      label="Replace and re-index"
                      onDone={refresh}
                      submit={(f) =>
                        api(
                          "/knowledge/documents/" +
                            d.id +
                            "/content?version=" +
                            d.version,
                          "PUT",
                          f.get("file"),
                        )
                      }
                    >
                      <label>
                        New version of the same file type
                        <input type="file" name="file" required />
                      </label>
                    </Form>
                    <Form
                      label="Delete document"
                      onDone={refresh}
                      submit={() => {
                        if (!confirm("Delete " + d.name + "?"))
                          throw Error("Cancelled.");
                        return api(
                          "/knowledge/documents/" + d.id,
                          "DELETE",
                          {},
                        );
                      }}
                    >
                      {null}
                    </Form>
                  </Allow>
                )}
              </details>
            ))
          ) : (
            <p>No documents available.</p>
          )
        ) : (
          <State error={error} loading={!error} />
        )}
      </Panel>
      {preview && (
        <Panel title="Document text">
          <p>{preview}</p>
        </Panel>
      )}
    </>
  );
}
type Answer = {
  observed: string[];
  rule_findings: string[];
  citations: Citation[];
  mode: string;
  interpretation: string | null;
  recommendations: string[];
  uncertainty: string;
};
export function Investigation() {
  const [answer, set] = useState<Answer | null>(null);
  const history =
    useData<{ id: number; question: string; subject: { answer?: Answer } }[]>(
      "/knowledge/history",
    );
  return (
    <>
      <Panel title="Evidence and knowledge investigation">
        <Form
          label="Investigate"
          submit={async (f) => {
            set(null);
            set(
              await api<Answer>("/knowledge/investigate", "POST", {
                question: f.get("question"),
                alert_id: Number(f.get("alert")) || null,
                incident_id: Number(f.get("incident")) || null,
                local_model: f.get("local") === "on",
              }),
            );
            history.reload();
          }}
        >
          <label>
            Question
            <textarea name="question" required maxLength={500} />
          </label>
          <label>
            Alert ID (optional)
            <input type="number" name="alert" min={1} />
          </label>
          <label>
            Incident ID (optional)
            <input type="number" name="incident" min={1} />
          </label>
          <label>
            <input type="checkbox" name="local" />
            Use configured local model
          </label>
        </Form>
        {answer && (
          <>
            <JsonFacts
              values={{
                "Observed evidence": answer.observed,
                "Rule findings": answer.rule_findings,
                "Model status": answer.mode,
                Interpretation: answer.interpretation,
                Uncertainty: answer.uncertainty,
                "Suggested checks": answer.recommendations,
              }}
            />
            <h3>Retrieved documents</h3>
            <Citations rows={answer.citations} />
          </>
        )}
      </Panel>
      <Panel title="Your investigation history">
        {history.data ? (
          history.data.length ? (
            history.data.map((r) => (
              <details key={r.id}>
                <summary>{r.question}</summary>
                {r.subject.answer && (
                  <>
                    <p>
                      {r.subject.answer.mode} · {r.subject.answer.uncertainty}
                    </p>
                    <Citations rows={r.subject.answer.citations} />
                  </>
                )}
                <Allow permission="reports.export">
                  <a
                    href={apiUrl("/knowledge/history/" + r.id + "/report.pdf")}
                  >
                    Download investigation PDF
                  </a>
                </Allow>
              </details>
            ))
          ) : (
            <p>No saved investigations.</p>
          )
        ) : (
          <State error={history.error} loading={!history.error} />
        )}
      </Panel>
    </>
  );
}
