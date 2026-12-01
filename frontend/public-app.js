(function () {
  'use strict';
  if (!window.WINNOW_PUBLIC_MODE) return;
  var guest = new URLSearchParams(window.location.search).get('guest') === '1';
  var config = window.WINNOW_SUPABASE || {};
  if (!guest && (!config.url || !config.anonKey || !window.supabase)) {
    window.location.replace('../signup.html');
    return;
  }
  window.WINNOW_PUBLIC_APP = true;
  document.body.classList.add('hosted');
  if (guest) {
    window.WINNOW_GUEST = true;
    document.body.classList.add('guest');
    document.getElementById('guest-banner').hidden = false;
  }
  var originalFetch = window.fetch.bind(window);
  var client = config.url && config.anonKey && window.supabase
    ? window.supabase.createClient(config.url, config.anonKey, guest ? {
      auth: { storageKey: 'winnow-guest-session', detectSessionInUrl: false }
    } : undefined)
    : null;

  function getSession() {
    if (!client) return Promise.reject(new Error('Guest access is temporarily unavailable.'));
    return client.auth.getSession().then(function (result) {
      if (result.error) throw result.error;
      return result.data && result.data.session;
    });
  }
  var guestSession;
  function getGuestSession() {
    if (!guestSession) {
      var start = function () {
        return getSession().then(function (session) {
          if (session && session.user && session.user.is_anonymous === true) return session;
          return client.auth.signInAnonymously().then(function (result) {
            if (result.error || !result.data.session || result.data.session.user.is_anonymous !== true) {
              throw new Error('Guest sign-in is temporarily unavailable. Try again shortly.');
            }
            return result.data.session;
          });
        });
      };
      var locks = window.navigator.locks;
      guestSession = (locks ? locks.request('winnow-guest-sign-in', start) : start())
        .catch(function (error) { guestSession = null; throw error; });
    }
    return guestSession.then(function () {
      return getSession().then(function (session) {
        if (session && session.user && session.user.is_anonymous === true) return session;
        guestSession = null;
        throw new Error('Your guest session ended. Reload the demo to continue.');
      });
    });
  }

  function signIn() { window.location.replace('../signup.html'); }
  window.fetch = function (input, options) {
    var url = typeof input === 'string' ? input : input.url;
    if (!/^\/api\//.test(url)) return originalFetch(input, options);
    if (guest && url !== '/api/guest/demo' && url !== '/api/guest/remediate') {
      return Promise.reject(new Error('Sign in with GitHub to use this feature.'));
    }
    return (guest ? getGuestSession() : getSession()).then(function (session) {
      if (!session) { signIn(); throw new Error('Sign in to continue.'); }
      var headers = new Headers((options && options.headers) || (input.headers || {}));
      headers.set('Authorization', 'Bearer ' + session.access_token);
      var requestOptions = Object.assign({}, options || {}, { headers: headers });
      var apiOrigin = (window.WINNOW_API_ORIGIN || '').replace(/\/$/, '');
      if (!/^https:\/\//.test(apiOrigin)) throw new Error('Winnow API is not configured.');
      return originalFetch(apiOrigin + url, requestOptions).then(function (response) {
        if (response.status === 401 && !guest) signIn();
        return response;
      });
    });
  };

  if (guest) return;
  var accountLink = document.getElementById('hosted-account-link');
  var accountDialog = document.getElementById('account-dialog');
  var accountDialogName = document.getElementById('account-dialog-name');
  var accountDialogError = document.getElementById('account-dialog-error');
  var accountCancel = document.getElementById('account-dialog-cancel');
  var accountSignOut = document.getElementById('account-dialog-sign-out');
  function accountName(user) {
    var metadata = user.user_metadata || {};
    var identities = user.identities || [];
    var github = identities.find(function (identity) { return identity.provider === 'github'; });
    var identityData = github && github.identity_data || {};
    var candidates = [metadata.full_name, metadata.name, identityData.full_name,
      identityData.name, metadata.user_name, identityData.user_name,
      metadata.preferred_username, identityData.preferred_username];
    for (var i = 0; i < candidates.length; i++) {
      if (typeof candidates[i] === 'string' && candidates[i].trim()) return candidates[i].trim();
    }
    if (typeof user.email === 'string' && user.email.includes('@')) return user.email.split('@')[0];
    return 'Your account';
  }
  function showAccount(session) {
    if (!session || !session.user) return;
    var name = accountName(session.user);
    accountLink.textContent = name;
    accountLink.title = 'Account options: ' + name;
    accountLink.setAttribute('aria-label', 'Account options for ' + name);
    accountDialogName.textContent = name;
    accountLink.hidden = false;
  }
  accountLink.addEventListener('click', function (event) {
    event.preventDefault();
    accountDialogError.hidden = true;
    accountDialog.showModal();
    accountCancel.focus();
  });
  accountCancel.addEventListener('click', function () { accountDialog.close(); });
  accountSignOut.addEventListener('click', function () {
    accountSignOut.disabled = true;
    client.auth.signOut().then(function (result) {
      if (result.error) throw result.error;
      window.location.replace('../signup.html');
    }).catch(function () {
      accountSignOut.disabled = false;
      accountDialogError.textContent = 'Could not log out. Try again.';
      accountDialogError.hidden = false;
    });
  });
  getSession().then(function (session) {
    if (!session) { signIn(); return; }
    showAccount(session);
  }).catch(signIn);
  client.auth.onAuthStateChange(function (event, session) {
    if (session) showAccount(session);
    else accountLink.hidden = true;
  });

  document.querySelectorAll('[data-load-demo], [data-source-tab="demo"], #reanalyze, #scan-aws, [data-scan-aws], [data-source-tab="live"], #scan-organization, [data-goto="settings"]').forEach(function (element) {
    element.hidden = true;
  });
})();
