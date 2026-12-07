import React, { useState } from "react";

export function SignupForm({ user }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [agreed, setAgreed] = useState(false);

  const emailOk = email.includes("@") && email.length <= 254;
  const passwordOk = password.length >= 12;
  const canSubmit = emailOk && passwordOk && agreed;

  return (
    <div className="card" style={{ padding: 16 }}>
      <input value={email} onChange={(e) => setEmail(e.target.value)} />
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
      <button disabled={!canSubmit}>Sign up</button>
      {user.role === "admin" && <a href="/admin">Admin panel</a>}
    </div>
  );
}
