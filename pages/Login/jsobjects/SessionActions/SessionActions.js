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
    let waiting = false;
    try {
      await removeValue('auth');
      const token = appsmith.store.authSession?.token;
      if (token) {
        const result = this.payload(await getCurrentSession.run({token}));
        if (await this.accept(result, token)) return navigateTo('Fleet', {}, 'SAME_WINDOW');
        await removeValue('authSession');
      }
      const expectedUser = appsmith.store.trustedLoginUserId;
      if (!expectedUser) return false;
      await windowMessageListener(origin, async message => {
        if (message?.kind !== 'parqos-resume') return;
        await unlistenWindowMessage(origin);
        if (!/^[0-9a-f]{64}$/.test(message.token || '') ||
            SessionActions.busy || appsmith.store.authSession?.token) return;
        SessionActions.busy = true;
        try {
          const restored = SessionActions.payload(await getCurrentSession.run({token:message.token}));
          // A cookie from a previous login must never switch the account.
          if (String(restored?.auth?.userId || '') !== expectedUser ||
              appsmith.store.trustedLoginUserId !== expectedUser) return;
          if (await SessionActions.accept(restored, message.token)) {
            return navigateTo('Fleet', {}, 'SAME_WINDOW');
          }
        } catch (e) {
          showAlert('Не удалось проверить сессию. Повторите попытку.', 'error');
        } finally { SessionActions.busy = false; }
      });
      waiting = true;
      this.busy = false;
      await postWindowMessage({kind:'parqos-mobile',operation:'resume'}, 'window', origin).catch(() => false);
      return false;
    } catch (e) {
      showAlert('Не удалось проверить сессию. Повторите попытку.', 'error');
      return false;
    } finally { if (!waiting) this.busy = false; }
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
        await postWindowMessage({kind:'parqos-mobile',operation:'pair',ticket:result.ticket},
          'window','https://mb.parqos.pro').catch(() => false);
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
