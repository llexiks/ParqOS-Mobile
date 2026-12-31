export default {
  busy: false,

  payload(rows) {
    const value = rows?.[0]?.session;
    return typeof value === 'string' ? JSON.parse(value) : value;
  },

  route(auth) {
    if (!auth) return null;
    return Number(auth.fleetId) > 0 && ['owner', 'manager'].includes(auth.role) ? 'Fleet' : null;
  },

  async accept(result, token) {
    if (result?.ok !== true || !this.route(result.auth) || !/^[0-9a-f]{64}$/.test(token || '')) return false;
    const expiresAt = Date.parse(result.expiresAt);
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return false;
    // Сохраняем прежнюю форму auth для потребителей; она не доказывает право серверу.
    await storeValue('authSession', { token, expiresAt: result.expiresAt }, true);
    await storeValue('auth', result.auth, false);
    return true;
  },

  async current() {
    if (this.busy) return false;
    this.busy = true;
    const origin = 'https://mb.parqos.pro';
    // Temporary diagnostics for the Mobile test wrapper. Only fixed stage names leave the iframe.
    const diagnostic = stage => {
      if (String(appsmith.URL?.queryParams?.td_diag) !== '1') return;
      try {
        postWindowMessage({kind:'parqos-mobile',operation:'diag',stage}, 'window', origin);
      } catch (ignore) { return; }
    };
    diagnostic('start');
    try {
      await removeValue('auth');
      const token = appsmith.store.authSession?.token;
      if (token) {
        diagnostic('check');
        const result = this.payload(await getCurrentSession.run({token}));
        if (await this.accept(result, token)) {
          diagnostic('short');
          return navigateTo('Fleet', {}, 'SAME_WINDOW');
        }
        await removeValue('authSession');
      }
      const expectedUser = appsmith.store.trustedLoginUserId;
      if (!expectedUser && String(appsmith.URL?.queryParams?.td_mobile) !== '2') return false;
      diagnostic('resume');
      const requestId = crypto.randomUUID();
      const reply = new BroadcastChannel('parqos-resume-' + requestId);
      try {
        const response = new Promise(resolve => {
          reply.onmessage = event => resolve(event.data);
          setTimeout(() => resolve(null), 5000);
        });
        await postWindowMessage({kind:'parqos-mobile',operation:'resume',requestId,expectedUser:expectedUser || ''}, 'window', origin);
        const message = await response;
        if (message?.kind !== 'parqos-resume' || !/^[0-9a-f]{64}$/.test(message.token || '') ||
            appsmith.store.authSession?.token) {
          diagnostic(message ? 'reject' : 'timeout');
          return false;
        }
        const restored = this.payload(await getCurrentSession.run({token:message.token}));
        const user = String(restored?.auth?.userId || '');
        const bound = message.boundUser || expectedUser;
        const matched = bound ? user === bound :
          !!message.legacyLogin && restored?.auth?.login === message.legacyLogin;
        if (!user || !matched || (expectedUser && expectedUser !== user) ||
            appsmith.store.trustedLoginUserId !== expectedUser) {
          diagnostic(restored?.ok === true ? 'invalid' : 'reject');
          return false;
        }
        if (await this.accept(restored, message.token)) {
          await storeValue('trustedLoginUserId', user, true);
          await postWindowMessage({kind:'parqos-mobile',operation:'confirm',requestId,user},
            'window',origin);
          diagnostic('accepted');
          return navigateTo(this.route(restored.auth), {}, 'SAME_WINDOW');
        }
        return false;
      } finally { reply.close(); }
    } catch (e) {
      diagnostic('error');
      showAlert('Не удалось проверить сессию. Повторите попытку.', 'error');
      return false;
    } finally { this.busy = false; }
  },

  async login() {
    if (this.busy) return false;
    this.busy = true;
    let destination;
    try {
      if (!inpLogin.text || !inpPassword.text) {
        showAlert('Введите логин и пароль', 'error');
        return false;
      }
      // Invalidate the previous binding before starting a password login in the Mobile wrapper.
      let attempt;
      if (String(appsmith.URL?.queryParams?.td_mobile) === '2') {
        attempt = crypto.randomUUID();
        const reply = new BroadcastChannel('parqos-resume-' + attempt);
        try {
          const response = new Promise(resolve => {
            reply.onmessage = event => resolve(event.data?.prepared === true);
            setTimeout(() => resolve(false), 5000);
          });
          await postWindowMessage({kind:'parqos-mobile',operation:'prepare',requestId:attempt},
            'window','https://mb.parqos.pro');
          if (!(await response)) throw new Error('PAIR_NOT_PREPARED');
        } finally { reply.close(); }
      }
      // Перед повторным входом отзываем собственную прежнюю сессию.
      if (appsmith.store.authSession?.token) {
        const previous = this.payload(await revokeSession.run());
        if (previous?.ok !== true) throw new Error('SESSION_REVOKE_FAILED');
      }
      await clearStore();
      const result = this.payload(await checkUserPassword.run());
      if (result?.code === 'TRUST_DENIED' || (result?.ok === true && !this.route(result.auth))) {
        showAlert('Вход в автопарк доступен владельцу парка и менеджеру.', 'warning');
        return false;
      }
      if (!(await this.accept(result, result?.token))) {
        showAlert(result?.code === 'TRY_LATER'
          ? 'Слишком много попыток. Попробуйте позже.' : 'Неверный логин или пароль', 'error');
        return false;
      }
      destination = this.route(result.auth);
      if (result.ticket && result.auth?.userId) {
        await storeValue('trustedLoginUserId', String(result.auth.userId), true);
        await postWindowMessage({kind:'parqos-mobile',operation:'pair',ticket:result.ticket,attempt,user:String(result.auth.userId)},
          'window','https://mb.parqos.pro');
      }
    } catch (e) {
      showAlert('Не удалось выполнить вход. Повторите попытку.', 'error');
      return false;
    } finally {
      await Promise.allSettled([resetWidget('inpPassword', true), checkUserPassword.clear()]);
      this.busy = false;
    }
    return navigateTo(destination, {}, 'SAME_WINDOW');
  },

  async logout() {
    if (this.busy) return false;
    this.busy = true;
    try {
      if (appsmith.store.authSession?.token) {
        const result = this.payload(await revokeSession.run());
        if (result?.ok !== true) throw new Error('SESSION_REVOKE_FAILED');
      }
      await clearStore();
      await getCurrentSession.clear();
      await revokeSession.clear();
    } catch (e) {
      // Не объявляем серверный logout успешным, если запрос отзыва не подтверждён.
      showAlert('Не удалось завершить выход. Повторите попытку.', 'error');
      return false;
    } finally { this.busy = false; }
    return navigateTo('Login', {}, 'SAME_WINDOW');
  }
};
