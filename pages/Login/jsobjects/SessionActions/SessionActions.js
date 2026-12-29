export default {
  busy: false,

  payload(rows) {
    const value = rows?.[0]?.session;
    return typeof value === 'string' ? JSON.parse(value) : value;
  },

  route(auth) {
    if (!auth || !['owner', 'manager', 'accountant', 'mechanic', 'investor'].includes(auth.role)) return null;
    if (auth.role === 'investor') {
      return auth.scopeType === 'investor' && Number(auth.scopeId) > 0
        ? 'Main' : null;
    }
    if (!(Number(auth.fleetId) > 0)) return null;
    return ['owner', 'manager'].includes(auth.role) ? 'Fleet' : null;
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
    const token = appsmith.store.authSession?.token;
    // Старое auth без токена больше не признаётся сессией.
    await removeValue('auth');
    if (!token) { await removeValue('authSession'); return false; }
    try {
      const result = this.payload(await getCurrentSession.run());
      if (await this.accept(result, token)) return true;
      await removeValue('authSession');
      return false;
    } catch (e) {
      // При отказе сети роль не восстанавливается из старого store.
      showAlert('Не удалось проверить сессию. Повторите попытку.', 'error');
      return false;
    }
  },

  async login() {
    if (this.busy) return false;
    this.busy = true;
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
      if (result?.ok === true && !this.route(result.auth)) {
        showAlert('Мобильный кабинет доступен владельцу парка, менеджеру и инвестору.', 'warning');
        return false;
      }
      if (!(await this.accept(result, result?.token))) {
        showAlert(result?.code === 'TRY_LATER'
          ? 'Слишком много попыток. Попробуйте позже.' : 'Неверный логин или пароль', 'error');
        return false;
      }
      showAlert('Вход выполнен', 'success');
      await navigateTo(this.route(result.auth), {}, 'SAME_WINDOW');
      return true;
    } catch (e) {
      showAlert('Не удалось выполнить вход. Повторите попытку.', 'error');
      return false;
    } finally {
      await Promise.allSettled([resetWidget('inpPassword', true), checkUserPassword.clear()]);
      this.busy = false;
    }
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
      await navigateTo('Login', {}, 'SAME_WINDOW');
      return true;
    } catch (e) {
      // Не объявляем серверный logout успешным, если запрос отзыва не подтверждён.
      showAlert('Не удалось завершить выход. Повторите попытку.', 'error');
      return false;
    } finally { this.busy = false; }
  }
};
