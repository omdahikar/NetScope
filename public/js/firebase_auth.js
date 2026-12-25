/**
 * NetScope Firebase Authentication & User License Manager
 * Real Google OAuth & Email/Password Authentication
 */

// Firebase Configuration from Google Cloud / Firebase console
const firebaseConfig = {
  apiKey: "AIzaSyBjN3U1hDpOyJ70yk2GK1EgNbQG7fZEEzU",
  authDomain: "first-project-1f568.firebaseapp.com",
  projectId: "first-project-1f568",
  storageBucket: "first-project-1f568.firebasestorage.app",
  messagingSenderId: "1054866722642",
  appId: "1:1054866722642:web:81d0736d398e94c4abb48b",
  measurementId: "G-Q8TRQLVCKC"
};

class NetScopeAuth {
  constructor() {
    this.app = null;
    this.auth = null;
    this.currentUser = null;
    this.userTier = "Community Free";

    this.initFirebase();
    this.setupListeners();
  }

  async initFirebase() {
    try {
      if (typeof firebase !== "undefined") {
        this.app = firebase.apps.length ? firebase.app() : firebase.initializeApp(firebaseConfig);
        this.auth = firebase.auth();

        // Set local persistence so login survives page refreshes
        await this.auth.setPersistence(firebase.auth.Auth.Persistence.LOCAL);

        // Check for redirect result (if popup was blocked or mobile redirect used)
        this.auth.getRedirectResult().then((result) => {
          if (result && result.user) {
            this.handleAuthStateChange(result.user);
            window.netscope?.showToast(`Signed in as ${result.user.displayName || result.user.email}`);
          }
        }).catch((error) => {
          console.error("Redirect sign-in error:", error);
          this.showAuthError(error.message);
        });

        // Listen to active auth state changes
        this.auth.onAuthStateChanged((user) => {
          this.handleAuthStateChange(user);
        });
      } else {
        console.error("Firebase SDK script not loaded.");
      }
    } catch (err) {
      console.error("Firebase initialization error:", err);
    }
  }

  setupListeners() {
    // Open Auth Modal
    document.getElementById("btnNavSignIn")?.addEventListener("click", () => this.openAuthModal("signin"));
    document.getElementById("btnNavSignUp")?.addEventListener("click", () => this.openAuthModal("signup"));
    document.getElementById("heroCtaTrial")?.addEventListener("click", () => this.openAuthModal("signup"));
    
    // Close Auth Modal
    document.getElementById("closeAuthModal")?.addEventListener("click", () => this.closeAuthModal());
    document.getElementById("authBackdrop")?.addEventListener("click", (e) => {
      if (e.target.id === "authBackdrop") this.closeAuthModal();
    });

    // Auth Tabs
    const tabSignin = document.getElementById("tabAuthSignIn");
    const tabSignup = document.getElementById("tabAuthSignUp");
    const formSignin = document.getElementById("formSignIn");
    const formSignup = document.getElementById("formSignUp");

    tabSignin?.addEventListener("click", () => {
      tabSignin.classList.add("active");
      tabSignup.classList.remove("active");
      formSignin.style.display = "block";
      formSignup.style.display = "none";
    });

    tabSignup?.addEventListener("click", () => {
      tabSignup.classList.add("active");
      tabSignin.classList.remove("active");
      formSignup.style.display = "block";
      formSignin.style.display = "none";
    });

    // Form Submissions (Email / Password)
    formSignin?.addEventListener("submit", (e) => this.handleEmailSignIn(e));
    formSignup?.addEventListener("submit", (e) => this.handleEmailSignUp(e));

    // Real Google Sign-In
    document.getElementById("btnGoogleSignIn")?.addEventListener("click", () => this.handleGoogleSignIn());

    // Demo Guest Sign-In
    document.getElementById("btnGuestSignIn")?.addEventListener("click", () => this.handleGuestSignIn());

    // User Profile Pill click
    document.getElementById("navUserPill")?.addEventListener("click", () => this.openProfileModal());
    document.getElementById("closeProfileModal")?.addEventListener("click", () => this.closeProfileModal());
    document.getElementById("profileModal")?.addEventListener("click", (e) => {
      if (e.target.id === "profileModal") this.closeProfileModal();
    });
    document.getElementById("btnSignOut")?.addEventListener("click", () => this.handleSignOut());

    // Close modals with Escape key
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        this.closeAuthModal();
        this.closeProfileModal();
      }
    });

    // Pricing plan action buttons
    document.querySelectorAll(".btn-plan-select").forEach(btn => {
      btn.addEventListener("click", (e) => {
        const plan = e.currentTarget.getAttribute("data-plan") || "Pro";
        this.selectPlan(plan);
      });
    });
  }

  openAuthModal(mode = "signin") {
    const modal = document.getElementById("authBackdrop");
    if (!modal) return;
    modal.classList.add("active");

    const tabSignin = document.getElementById("tabAuthSignIn");
    const tabSignup = document.getElementById("tabAuthSignUp");
    const formSignin = document.getElementById("formSignIn");
    const formSignup = document.getElementById("formSignUp");

    if (mode === "signup") {
      tabSignup?.click();
    } else {
      tabSignin?.click();
    }
  }

  closeAuthModal() {
    document.getElementById("authBackdrop")?.classList.remove("active");
    const errBox = document.getElementById("authErrorBox");
    if (errBox) errBox.style.display = "none";
  }

  /**
   * Real Google Sign-In with OAuth Provider
   */
  async handleGoogleSignIn() {
    if (!this.auth) {
      this.showAuthError("Firebase Authentication service is initializing. Please wait...");
      return;
    }

    const googleBtn = document.getElementById("btnGoogleSignIn");
    const originalText = googleBtn ? googleBtn.innerHTML : "";

    try {
      if (googleBtn) {
        googleBtn.disabled = true;
        googleBtn.innerHTML = `<span>Connecting to Google...</span>`;
      }

      const provider = new firebase.auth.GoogleAuthProvider();
      provider.addScope("profile");
      provider.addScope("email");
      provider.setCustomParameters({
        prompt: "select_account"
      });

      // Try popup first
      try {
        const result = await this.auth.signInWithPopup(provider);
        if (result && result.user) {
          this.currentUser = result.user;
          this.userTier = "Pro Security Analyst (Google Verified)";
          this.updateUserUI();
          this.closeAuthModal();
          window.netscope?.showToast(`Signed in with Google as ${result.user.displayName || result.user.email}!`);
        }
      } catch (popupErr) {
        // If popup was blocked by browser, fallback to redirect
        if (popupErr.code === "auth/popup-blocked" || popupErr.code === "auth/cancelled-popup-request") {
          console.warn("Popup blocked, falling back to redirect...", popupErr);
          await this.auth.signInWithRedirect(provider);
          return;
        } else if (popupErr.code === "auth/popup-closed-by-user") {
          this.showAuthError("Sign-in cancelled. Please choose your Google account in the popup window.");
          return;
        } else {
          throw popupErr;
        }
      }
    } catch (err) {
      console.error("Google Authentication error:", err);
      this.showAuthError(err.message || "Unable to complete Google Sign-In.");
    } finally {
      if (googleBtn) {
        googleBtn.disabled = false;
        googleBtn.innerHTML = originalText;
      }
    }
  }

  async handleEmailSignIn(e) {
    e.preventDefault();
    const email = document.getElementById("signInEmail").value.trim();
    const pass = document.getElementById("signInPassword").value;
    const submitBtn = e.target.querySelector("button[type='submit']");

    if (!email || !pass) {
      this.showAuthError("Please fill in both email and password.");
      return;
    }

    try {
      if (submitBtn) submitBtn.innerText = "Verifying...";
      if (this.auth) {
        const result = await this.auth.signInWithEmailAndPassword(email, pass);
        this.currentUser = result.user;
        this.userTier = "Pro Security Analyst";
        this.updateUserUI();
        this.closeAuthModal();
        window.netscope?.showToast(`Welcome back, ${this.currentUser.displayName || email.split('@')[0]}!`);
      }
    } catch (err) {
      console.error("Sign-in error:", err);
      this.showAuthError(err.message || "Failed to sign in. Please check your credentials.");
    } finally {
      if (submitBtn) submitBtn.innerText = "Sign In to NetScope";
    }
  }

  async handleEmailSignUp(e) {
    e.preventDefault();
    const name = document.getElementById("signUpName")?.value.trim() || "";
    const email = document.getElementById("signUpEmail").value.trim();
    const pass = document.getElementById("signUpPassword").value;
    const submitBtn = e.target.querySelector("button[type='submit']");

    if (!email || pass.length < 6) {
      this.showAuthError("Password must be at least 6 characters.");
      return;
    }

    try {
      if (submitBtn) submitBtn.innerText = "Creating Account...";
      if (this.auth) {
        const result = await this.auth.createUserWithEmailAndPassword(email, pass);
        if (name && result.user) {
          await result.user.updateProfile({ displayName: name });
        }
        this.currentUser = result.user;
        this.userTier = "Pro Security Analyst (Trial)";
        this.updateUserUI();
        this.closeAuthModal();
        window.netscope?.showToast("Account created successfully! Welcome to NetScope.");
      }
    } catch (err) {
      console.error("Sign-up error:", err);
      this.showAuthError(err.message || "Failed to create account.");
    } finally {
      if (submitBtn) submitBtn.innerText = "Create Free Account";
    }
  }

  handleGuestSignIn() {
    this.currentUser = {
      email: "demo.analyst@netscope.io",
      displayName: "Demo Security Lead",
      uid: "demo_analyst_soc",
      photoURL: null
    };
    this.userTier = "Pro Security Analyst (Demo)";
    this.updateUserUI();
    this.closeAuthModal();
    window.netscope?.showToast("Signed in as Demo Security Analyst (Pro Plan Unlocked).");
  }

  handleAuthStateChange(user) {
    if (user) {
      this.currentUser = user;
      this.userTier = user.providerData?.some(p => p.providerId === "google.com")
        ? "Pro Security Analyst (Google Verified)"
        : "Pro Security Analyst";
    } else {
      this.currentUser = null;
      this.userTier = "Community Free";
    }
    this.updateUserUI();
  }

  updateUserUI() {
    const navAuthButtons = document.getElementById("navAuthButtons");
    const navUserPill = document.getElementById("navUserPill");
    const userDisplayName = document.getElementById("userDisplayName");
    const userAvatar = document.getElementById("userAvatar");

    if (this.currentUser) {
      if (navAuthButtons) navAuthButtons.style.display = "none";
      if (navUserPill) navUserPill.style.display = "flex";

      const name = this.currentUser.displayName || this.currentUser.email.split("@")[0];
      if (userDisplayName) userDisplayName.innerText = name;

      if (userAvatar) {
        if (this.currentUser.photoURL) {
          userAvatar.innerHTML = `<img src="${this.currentUser.photoURL}" alt="${name}" style="width: 100%; height: 100%; border-radius: 50%; object-fit: cover;">`;
          userAvatar.style.background = "transparent";
        } else {
          userAvatar.innerText = name[0].toUpperCase();
          userAvatar.style.background = "var(--accent-cyan)";
        }
      }
    } else {
      if (navAuthButtons) navAuthButtons.style.display = "flex";
      if (navUserPill) navUserPill.style.display = "none";
    }
  }

  openProfileModal() {
    const modal = document.getElementById("profileModal");
    if (!modal || !this.currentUser) return;

    const emailEl = document.getElementById("profileEmail");
    const tierEl = document.getElementById("profileTier");
    const apiKeyEl = document.getElementById("profileApiKey");

    if (emailEl) emailEl.innerText = this.currentUser.email || "No email";
    if (tierEl) tierEl.innerText = this.userTier;
    if (apiKeyEl) apiKeyEl.value = `ns_live_${this.currentUser.uid || '89a2b7e1'}_prod_soc`;

    modal.classList.add("active");
  }

  closeProfileModal() {
    document.getElementById("profileModal")?.classList.remove("active");
  }

  async handleSignOut() {
    try {
      if (this.auth) {
        await this.auth.signOut();
      }
    } catch (e) {
      console.warn("Sign out error:", e);
    }
    this.currentUser = null;
    this.userTier = "Community Free";
    this.updateUserUI();
    this.closeProfileModal();
    window.netscope?.showToast("Logged out successfully.");
  }

  selectPlan(planName) {
    if (planName === "Free") {
      document.getElementById("analyzer")?.scrollIntoView({ behavior: "smooth" });
      window.netscope?.showToast("Community Free tier is active in your browser!");
      return;
    }

    if (!this.currentUser) {
      this.openAuthModal("signup");
      window.netscope?.showToast(`Please sign in with Google or Email to activate ${planName} Plan.`);
      return;
    }

    this.userTier = `${planName} License (Active)`;
    this.updateUserUI();
    window.netscope?.showToast(`Plan updated! You are now subscribed to ${planName}.`);
  }

  showAuthError(msg) {
    const errBox = document.getElementById("authErrorBox");
    if (errBox) {
      errBox.innerText = msg;
      errBox.style.display = "block";
      setTimeout(() => { errBox.style.display = "none"; }, 6500);
    }
  }
}

// Instantiate Auth
window.addEventListener("DOMContentLoaded", () => {
  window.netscopeAuth = new NetScopeAuth();
});
