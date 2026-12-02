import { useState } from "react";
import prism from "./art/prism.svg";
import { api, type User } from "./api";
import { Form } from "./forms";
import { Brand, Notice } from "./ui";

export function Login({ done }: { done: (user: User) => void }) {
  const [register, setRegister] = useState(false);
  const [created, setCreated] = useState("");
  return (
    <main className="login">
      <div className="login-wrap">
        <Brand />
        <section className="login-card">
          <div className="login-icon">
            <img src={prism} alt="" width={100} height={100} />
          </div>
          <h1>
            {register ? "Create an analyst account" : "Workspace sign in"}
          </h1>
          {created && <Notice>Account created. Sign in to continue.</Notice>}
          <Form
            key={register ? "register" : "login"}
            label={register ? "Register" : "Sign in"}
            secondary={{
              label: register ? "Back to sign in" : "Create account",
              run: () => {
                setCreated("");
                setRegister(!register);
              },
            }}
            submit={async (f) => {
              const username = String(f.get("username"));
              const password = String(f.get("password"));
              if (register) {
                if (password !== f.get("confirm"))
                  throw Error("Passwords do not match.");
                await api("/register", "POST", { username, password });
                setCreated(username);
                setRegister(false);
              } else {
                done(await api<User>("/login", "POST", { username, password }));
              }
            }}
          >
            <label>
              Username
              <input
                name="username"
                autoComplete="username"
                defaultValue={created}
                maxLength={64}
                required
                autoFocus
                pattern={register ? "[A-Za-z0-9_.\\-]+" : undefined}
                title={
                  register
                    ? "Use letters, numbers, periods, underscores or hyphens."
                    : undefined
                }
              />
            </label>
            <label>
              Password
              <input
                type="password"
                name="password"
                autoComplete={register ? "new-password" : "current-password"}
                minLength={register ? 12 : undefined}
                maxLength={256}
                aria-describedby={register ? "password-guidance" : undefined}
                required
              />
            </label>
            {register && (
              <>
                <small id="password-guidance">Use 12 to 256 characters.</small>
                <label>
                  Confirm password
                  <input
                    type="password"
                    name="confirm"
                    autoComplete="new-password"
                    required
                  />
                </label>
              </>
            )}
          </Form>
        </section>
      </div>
    </main>
  );
}
