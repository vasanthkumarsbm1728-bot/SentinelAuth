
import { lazy, Suspense, useEffect, useMemo, useState } from "react";
import axios from "axios";
import {
  ShieldCheck,
  ShieldAlert,
  Activity,
  LockKeyhole,
  Users,
  LogOut,
  ChevronDown,
  LayoutDashboard,
  KeyRound,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Eye,
  EyeOff,
  Menu,
  X,
  Search,
  Filter,
  Clock3,
} from "lucide-react";

const RiskChart = lazy(() => import("./RiskChart"));

const API = "http://localhost:8000";

const api = axios.create({
  baseURL: API,
  headers: { "Content-Type": "application/json" },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("sentinel-token");

  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }

  return config;
});

function App() {
  const [page, setPage] = useState("dashboard");
  const [authMode, setAuthMode] = useState("login");

  const [user, setUser] = useState(
    localStorage.getItem("sentinel-user") || ""
  );

  const [token, setToken] = useState(
    localStorage.getItem("sentinel-token") || ""
  );

  const [mfaRequired, setMfaRequired] = useState(false);
  const [challengeToken, setChallengeToken] = useState("");

  const [profileOpen, setProfileOpen] = useState(false);
  const [mobileMenu, setMobileMenu] = useState(false);
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");

  const [events, setEvents] = useState([]);
  const [dashboard, setDashboard] = useState({});
  const [mfaSetup, setMfaSetup] = useState(null);
  const [mfaCode, setMfaCode] = useState("");

  const authenticated = Boolean(token);

  const notifyError = (err) => {
    setError(
      err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message ||
        "Something went wrong."
    );
  };

  const logout = () => {
    localStorage.removeItem("sentinel-token");
    localStorage.removeItem("sentinel-user");

    setToken("");
    setUser("");
    setPassword("");
    setOtp("");
    setChallengeToken("");
    setMfaRequired(false);
    setPage("dashboard");
    setProfileOpen(false);
    setError("");
    setSuccess("");
  };

  const loadDashboard = async () => {
    try {
      const response = await api.get("/dashboard");
      setDashboard(response.data || {});
    } catch (err) {
      notifyError(err);

      if (err.response?.status === 401) {
        logout();
      }
    }
  };

  const loadEvents = async () => {
    try {
      const response = await api.get("/events");
      const data = response.data;

      setEvents(Array.isArray(data) ? data : data.events || []);
    } catch (err) {
      notifyError(err);

      if (err.response?.status === 401) {
        logout();
      }
    }
  };

  const refreshAll = async () => {
    setRefreshing(true);
    setError("");

    try {
      await Promise.all([loadDashboard(), loadEvents()]);
    } finally {
      setRefreshing(false);
    }
  };

  useEffect(() => {
    if (authenticated) {
      loadDashboard();
      loadEvents();
    }
  }, [token]);

  // Username/password authentication
  const handleAuth = async (e) => {
    e.preventDefault();

    setLoading(true);
    setError("");
    setSuccess("");

    try {
      if (authMode === "register") {
        await api.post("/register", { username, password });

        setSuccess("Account created successfully. Please sign in.");
        setAuthMode("login");
        setPassword("");
        return;
      }

      const response = await api.post("/login", {
        username,
        password,
      });

      const data = response.data || {};

      const requiresMfa =
        data.mfa_required ||
        data.requires_mfa ||
        data.require_mfa;

      if (requiresMfa) {
        const challenge =
          data.challenge_token ||
          data.mfa_challenge_token ||
          data.mfa_token ||
          data.challenge ||
          "";

        if (!challenge) {
          throw new Error(
            "MFA is required, but the server did not return a challenge token."
          );
        }

        setChallengeToken(challenge);
        setMfaRequired(true);
        setOtp("");
        setSuccess("Password accepted. Enter your authenticator code.");
        return;
      }

      const newToken = data.access_token || data.token;

      if (!newToken) {
        throw new Error("Login response did not contain an access token.");
      }

      localStorage.setItem("sentinel-token", newToken);
      localStorage.setItem("sentinel-user", username);

      setToken(newToken);
      setUser(username);
      setMfaRequired(false);
      setChallengeToken("");
      setPage("dashboard");
    } catch (err) {
      notifyError(err);
    } finally {
      setLoading(false);
    }
  };

  // MFA login verification
  const handleMfaLogin = async (e) => {
    e.preventDefault();

    setLoading(true);
    setError("");
    setSuccess("");

    try {
      if (!challengeToken) {
        throw new Error("MFA challenge expired. Please sign in again.");
      }

      if (!/^\d{6}$/.test(otp)) {
        throw new Error("Enter a valid six-digit authenticator code.");
      }

      const response = await api.post(
        "/login/mfa",
        {
          username,
          code: otp,
          challenge_token: challengeToken,
        },
        {
          headers: {
            Authorization: `Bearer ${challengeToken}`,
          },
        }
      );

      const data = response.data || {};
      const newToken = data.access_token || data.token;

      if (!newToken) {
        throw new Error("MFA verification did not return an access token.");
      }

      localStorage.setItem("sentinel-token", newToken);
      localStorage.setItem("sentinel-user", username);

      setToken(newToken);
      setUser(username);
      setMfaRequired(false);
      setChallengeToken("");
      setOtp("");
      setPassword("");
      setPage("dashboard");

      setSuccess("Authentication successful. Welcome to SentinelAuth!");
    } catch (err) {
      notifyError(err);
    } finally {
      setLoading(false);
    }
  };

  // Explicitly request MFA setup only when the user chooses to configure it.
  const setupMfa = async () => {
    const confirmed = window.confirm(
      "MFA setup may create or replace your authenticator configuration. Continue only if you intend to configure MFA again. Do not do this if your existing authenticator is working."
    );

    if (!confirmed) return;

    setLoading(true);
    setError("");
    setSuccess("");

    try {
      const response = await api.post("/mfa/setup");
      setMfaSetup(response.data);
      setPage("mfa");
    } catch (err) {
      notifyError(err);
    } finally {
      setLoading(false);
    }
  };

  const activateMfa = async (e) => {
    e.preventDefault();

    setLoading(true);
    setError("");

    try {
      if (!/^\d{6}$/.test(mfaCode)) {
        throw new Error("Enter a valid six-digit authenticator code.");
      }

      await api.post("/mfa/activate", {
        code: mfaCode,
        otp: mfaCode,
        token: mfaCode,
      });

      setSuccess("MFA activation request completed.");
      setMfaCode("");
      setMfaSetup(null);
    } catch (err) {
      notifyError(err);
    } finally {
      setLoading(false);
    }
  };

  const navigate = (nextPage) => {
    setPage(nextPage);
    setMobileMenu(false);
    setProfileOpen(false);
    setError("");
    setSuccess("");

    if (nextPage === "events") loadEvents();
    if (nextPage === "dashboard") loadDashboard();
  };

  // Build a real risk chart from event timestamps and risk scores.
  const chartData = useMemo(() => {
    const days = {};

    events.forEach((event) => {
      const rawDate = event.created_at || event.timestamp;
      if (!rawDate) return;

      const date = new Date(rawDate);
      if (Number.isNaN(date.getTime())) return;

      const key = date.toLocaleDateString("en-IN", {
        day: "2-digit",
        month: "short",
      });

      if (!days[key]) {
        days[key] = { name: key, total: 0, count: 0, highRisk: 0 };
      }

      const risk = Number(event.risk_score) || 0;

      days[key].total += risk;
      days[key].count += 1;

      if (risk >= 60) {
        days[key].highRisk += 1;
      }
    });

    return Object.values(days)
      .map((day) => ({
        name: day.name,
        risk: day.count ? Math.round(day.total / day.count) : 0,
        events: day.count,
        highRisk: day.highRisk,
      }))
      .slice(-7);
  }, [events]);

  const stats = [
    {
      label: "Security Events",
      value: dashboard.total_events ?? events.length,
      icon: Activity,
      color: "purple",
      description: "Events recorded by the API",
    },
    {
      label: "Blocked Threats",
      value: dashboard.blocked_threats ?? "—",
      icon: ShieldAlert,
      color: "red",
      description: "Backend-reported threat metric",
    },
    {
      label: "Active Users",
      value: dashboard.active_users ?? "—",
      icon: Users,
      color: "blue",
      description: "Backend-reported active users",
    },
    {
      label: "Security Score",
      value:
        dashboard.security_score !== undefined &&
        dashboard.security_score !== null
          ? `${dashboard.security_score}%`
          : "—",
      icon: ShieldCheck,
      color: "green",
      description: "Calculated by the backend",
    },
  ];

  if (!authenticated) {
    return (
      <div className="auth-screen">
        <div className="auth-decoration decoration-one" />
        <div className="auth-decoration decoration-two" />

        <div className="auth-brand">
          <div className="brand-icon">
            <ShieldCheck size={27} />
          </div>

          <div>
            <h1>SentinelAuth</h1>
            <p>Intelligent Login Security</p>
          </div>
        </div>

        <div className="auth-card">
          <div className="auth-card-heading">
            <span className="eyebrow">SECURITY ACCESS</span>

            <h2>
              {mfaRequired
                ? "Verify your identity"
                : authMode === "login"
                ? "Welcome back"
                : "Create your account"}
            </h2>

            <p>
              {mfaRequired
                ? "Enter the six-digit code from your authenticator."
                : "Your security starts with SentinelAuth."}
            </p>
          </div>

          {error && <div className="alert error">{error}</div>}
          {success && <div className="alert success">{success}</div>}

          {mfaRequired ? (
            <form onSubmit={handleMfaLogin}>
              <label>Authenticator Code</label>

              <input
                value={otp}
                onChange={(e) =>
                  setOtp(e.target.value.replace(/\D/g, "").slice(0, 6))
                }
                placeholder="000000"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                required
              />

              <button className="primary-button" disabled={loading}>
                {loading ? "Verifying..." : "Verify & Sign In"}
              </button>

              <button
                type="button"
                className="text-button"
                onClick={() => {
                  setMfaRequired(false);
                  setChallengeToken("");
                  setOtp("");
                  setError("");
                  setSuccess("");
                }}
              >
                Back to login
              </button>
            </form>
          ) : (
            <form onSubmit={handleAuth}>
              <label>Username</label>

              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Enter username"
                autoComplete="username"
                required
              />

              <label>Password</label>

              <div className="password-field">
                <input
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password"
                  autoComplete={
                    authMode === "login"
                      ? "current-password"
                      : "new-password"
                  }
                  required
                />

                <button
                  type="button"
                  className="eye-button"
                  onClick={() => setShowPassword(!showPassword)}
                >
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>

              <button className="primary-button" disabled={loading}>
                {loading
                  ? "Please wait..."
                  : authMode === "login"
                  ? "Sign In"
                  : "Create Account"}
              </button>
            </form>
          )}

          {!mfaRequired && (
            <div className="auth-switch">
              {authMode === "login"
                ? "Don't have an account?"
                : "Already have an account?"}

              <button
                type="button"
                onClick={() => {
                  setAuthMode(authMode === "login" ? "register" : "login");
                  setError("");
                  setSuccess("");
                }}
              >
                {authMode === "login" ? "Register" : "Sign In"}
              </button>
            </div>
          )}

          <div className="auth-footer">
            <LockKeyhole size={14} />
            Protected by SentinelAuth security
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileMenu ? "mobile-open" : ""}`}>
        <div className="sidebar-brand">
          <div className="brand-icon">
            <ShieldCheck size={25} />
          </div>

          <div>
            <h2>SentinelAuth</h2>
            <span>SECURITY PLATFORM</span>
          </div>

          <button
            className="mobile-close"
            onClick={() => setMobileMenu(false)}
          >
            <X />
          </button>
        </div>

        <div className="sidebar-label">WORKSPACE</div>

        <button
          className={`nav-item ${page === "dashboard" ? "active" : ""}`}
          onClick={() => navigate("dashboard")}
        >
          <LayoutDashboard size={19} />
          Dashboard
        </button>

        <button
          className={`nav-item ${page === "events" ? "active" : ""}`}
          onClick={() => navigate("events")}
        >
          <Activity size={19} />
          Security Events
        </button>

        <button
          className={`nav-item ${page === "mfa" ? "active" : ""}`}
          onClick={() => navigate("mfa")}
        >
          <KeyRound size={19} />
          MFA Security
        </button>

        <div className="sidebar-bottom">
          <div className="protection-card">
            <div className="protection-icon">
              <ShieldCheck size={22} />
            </div>

            <strong>Protection Active</strong>
            <p>Your account is monitored by SentinelAuth.</p>

            <div className="online-status">
              <span />
              Security system online
            </div>
          </div>

          <div className="sidebar-user">
            <div className="avatar">
              {user.charAt(0).toUpperCase()}
            </div>

            <div className="sidebar-user-info">
              <strong>{user}</strong>
              <span>Authenticated User</span>
            </div>
          </div>
        </div>
      </aside>

      {mobileMenu && (
        <div
          className="mobile-backdrop"
          onClick={() => setMobileMenu(false)}
        />
      )}

      <main className="main-area">
        <header className="topbar">
          <button
            className="mobile-menu-button"
            onClick={() => setMobileMenu(true)}
          >
            <Menu />
          </button>

          <div className="breadcrumb">
            <span>SentinelAuth</span>
            <span>/</span>
            <strong>
              {page === "dashboard"
                ? "Dashboard"
                : page === "events"
                ? "Security Events"
                : "MFA Security"}
            </strong>
          </div>

          <div className="topbar-right">
            <div className="system-status">
              <span />
              API Connected
            </div>

            <div className="profile-wrapper">
              <button
                className="profile-button"
                onClick={() => setProfileOpen(!profileOpen)}
              >
                <div className="avatar">
                  {user.charAt(0).toUpperCase()}
                </div>

                <span>{user}</span>
                <ChevronDown size={16} />
              </button>

              {profileOpen && (
                <div className="profile-menu">
                  <div className="profile-menu-header">
                    <div className="avatar">
                      {user.charAt(0).toUpperCase()}
                    </div>

                    <div>
                      <strong>{user}</strong>
                      <span>Active session</span>
                    </div>
                  </div>

                  <button onClick={() => navigate("mfa")}>
                    <KeyRound size={17} />
                    MFA Security
                  </button>

                  <button onClick={refreshAll}>
                    <RefreshCw size={17} />
                    Refresh Dashboard
                  </button>

                  <button className="logout-option" onClick={logout}>
                    <LogOut size={17} />
                    Sign Out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <div className="page-content">
          {error && <div className="alert error">{error}</div>}
          {success && <div className="alert success">{success}</div>}

          {page === "dashboard" && (
            <>
              <div className="welcome-section">
                <div>
                  <span className="eyebrow">SECURITY OVERVIEW</span>
                  <h1>Security Dashboard</h1>
                  <p>
                    Monitor authentication activity and protect your application.
                  </p>
                </div>

                <button
                  className="secondary-button"
                  onClick={refreshAll}
                  disabled={refreshing}
                >
                  <RefreshCw size={16} />
                  {refreshing ? "Refreshing..." : "Refresh"}
                </button>
              </div>

              <div className="security-banner">
                <div className="banner-icon">
                  <ShieldCheck size={28} />
                </div>

                <div>
                  <strong>SentinelAuth Security Monitoring</strong>
                  <p>
                    Authentication activity and security event tracking are
                    available.
                  </p>
                </div>

                <span className="banner-badge">MONITORING</span>
              </div>

              <div className="stats-grid">
                {stats.map((stat) => {
                  const Icon = stat.icon;

                  return (
                    <div className="stat-card" key={stat.label}>
                      <div className={`stat-icon ${stat.color}`}>
                        <Icon size={22} />
                      </div>

                      <span>{stat.label}</span>
                      <strong>{stat.value}</strong>
                      <small>{stat.description}</small>
                    </div>
                  );
                })}
              </div>

              <div className="dashboard-grid">
                <section className="panel chart-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Risk Activity</h3>
                      <p>Average recorded event risk by day</p>
                    </div>

                    <span className="panel-tag">EVENT DATA</span>
                  </div>

                  <div className="chart-container">
                    <Suspense
                      fallback={
                        <div className="empty-state">
                          <Activity size={25} />
                          <p>Loading risk chart...</p>
                        </div>
                      }
                    >
                      <RiskChart data={chartData} />
                    </Suspense>
                  </div>
                </section>

                <section className="panel posture-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Security Posture</h3>
                      <p>Backend-reported score</p>
                    </div>

                    <ShieldCheck color="#34d399" size={22} />
                  </div>

                  <div className="posture-score">
                    <div className="score-ring">
                      <strong>
                        {dashboard.security_score ?? "—"}
                      </strong>
                      <span>Score</span>
                    </div>
                  </div>

                  <div className="posture-row">
                    <CheckCircle2 color="#34d399" size={18} />
                    Authentication enabled
                  </div>

                  <div className="posture-row">
                    <CheckCircle2 color="#34d399" size={18} />
                    Security event monitoring
                  </div>

                  <div className="posture-row">
                    <CheckCircle2 color="#34d399" size={18} />
                    Account protection active
                  </div>
                </section>
              </div>

              <section className="panel events-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Recent Security Events</h3>
                    <p>Authentication activity from your security API</p>
                  </div>

                  <button
                    className="text-button"
                    onClick={() => navigate("events")}
                  >
                    View All
                  </button>
                </div>

                <EventTable events={events.slice(0, 5)} />
              </section>
            </>
          )}

          {page === "events" && (
            <>
              <div className="welcome-section">
                <div>
                  <span className="eyebrow">THREAT MONITORING</span>
                  <h1>Security Events</h1>
                  <p>
                    Search, filter, and review recorded authentication activity.
                  </p>
                </div>

                <button
                  className="secondary-button"
                  onClick={loadEvents}
                  disabled={refreshing}
                >
                  <RefreshCw size={16} />
                  Refresh Events
                </button>
              </div>

              <section className="panel events-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Event Activity Log</h3>
                    <p>{events.length} records loaded from your API</p>
                  </div>

                  <span className="panel-tag">LIVE API DATA</span>
                </div>

                <EventTable events={events} searchable />
              </section>
            </>
          )}

          {page === "mfa" && (
            <>
              <div className="welcome-section">
                <div>
                  <span className="eyebrow">ACCOUNT PROTECTION</span>
                  <h1>MFA Security Center</h1>
                  <p>
                    Manage authenticator setup for your account.
                  </p>
                </div>
              </div>

              <section className="panel mfa-panel">
                <div className="mfa-hero-icon">
                  <LockKeyhole size={32} />
                </div>

                <h2>Multi-Factor Authentication</h2>

                <p>
                  Your login flow supports authenticator verification. This
                  screen does not currently query the backend for MFA enrollment
                  status.
                </p>

                <div className="mfa-note">
                  <AlertTriangle size={17} />
                  If your existing MFA authenticator is working, do not generate
                  a new setup. Reconfiguration may replace the current secret.
                </div>

                <button
                  className="primary-button compact"
                  onClick={setupMfa}
                  disabled={loading}
                >
                  {loading ? "Loading setup..." : "Configure / Reconfigure MFA"}
                </button>

                {mfaSetup && (
                  <div className="mfa-setup">
                    <h3>Authenticator Setup</h3>

                    <p>Scan the QR code with your authenticator app.</p>

                    {mfaSetup.qr_code && (
                      <img
                        className="qr-image"
                        src={mfaSetup.qr_code}
                        alt="MFA QR Code"
                      />
                    )}

                    {mfaSetup.qr_url && (
                      <img
                        className="qr-image"
                        src={mfaSetup.qr_url}
                        alt="MFA QR Code"
                      />
                    )}

                    {mfaSetup.secret && (
                      <div className="secret-box">
                        <span>Manual setup key</span>
                        <strong>{mfaSetup.secret}</strong>
                      </div>
                    )}

                    {mfaSetup.otpauth_url && (
                      <div className="secret-box">
                        <span>Authenticator URI</span>
                        <strong>{mfaSetup.otpauth_url}</strong>
                      </div>
                    )}

                    <form onSubmit={activateMfa}>
                      <label>Verification Code</label>

                      <input
                        value={mfaCode}
                        onChange={(e) =>
                          setMfaCode(
                            e.target.value.replace(/\D/g, "").slice(0, 6)
                          )
                        }
                        placeholder="Enter 6-digit code"
                        maxLength={6}
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        required
                      />

                      <button
                        className="primary-button"
                        disabled={loading}
                      >
                        {loading ? "Activating..." : "Activate MFA"}
                      </button>
                    </form>
                  </div>
                )}
              </section>
            </>
          )}

          <footer className="page-footer">
            <span>SentinelAuth Security Platform</span>
            <span>Authentication • Risk Monitoring • MFA</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function EventTable({ events, searchable = false }) {
  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("all");

  const filteredEvents = events.filter((event) => {
    const text = [
      event.event_type,
      event.username,
      event.ip_address,
      event.created_at,
      event.timestamp,
    ]
      .join(" ")
      .toLowerCase();

    const matchesSearch = text.includes(search.toLowerCase());
    const risk = Number(event.risk_score) || 0;

    const matchesRisk =
      riskFilter === "all" ||
      (riskFilter === "high" && risk >= 60) ||
      (riskFilter === "medium" && risk >= 30 && risk < 60) ||
      (riskFilter === "low" && risk < 30);

    return matchesSearch && matchesRisk;
  });

  return (
    <div className="table-wrapper">
      {searchable && (
        <div className="event-filters">
          <div className="event-search">
            <Search size={17} />

            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search event, username, IP..."
            />
          </div>

          <div className="event-filter-select">
            <Filter size={17} />

            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
            >
              <option value="all">All risk levels</option>
              <option value="high">High risk (60+)</option>
              <option value="medium">Medium risk (30–59)</option>
              <option value="low">Low risk (0–29)</option>
            </select>
          </div>

          <span className="filter-count">
            {filteredEvents.length} / {events.length} events
          </span>
        </div>
      )}

      <div className="event-table">
        <div className="table-header">
          <span>Event Type</span>
          <span>Username</span>
          <span>IP Address</span>
          <span>Risk Score</span>
          <span>Timestamp</span>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="empty-state">
            <Activity size={25} />
            <p>No matching security events found.</p>
          </div>
        ) : (
          filteredEvents.map((event, i) => {
            const risk = Number(event.risk_score) || 0;

            return (
              <div className="table-row" key={event.id || i}>
                <span>{event.event_type || "Security event"}</span>
                <span>{event.username || "—"}</span>
                <span>{event.ip_address || "—"}</span>

                <span>
                  <span
                    className={`risk-badge ${
                      risk >= 60
                        ? "risk-high"
                        : risk >= 30
                        ? "risk-medium"
                        : "risk-low"
                    }`}
                  >
                    {risk}
                  </span>
                </span>

                <span>
                  <Clock3 size={13} style={{ marginRight: 5 }} />
                  {event.created_at || event.timestamp || "—"}
                </span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

export default App;
