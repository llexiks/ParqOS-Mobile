export default {
  busy: false,
  role: null,

  payload(rows) {
    const value = rows?.[0]?.session;
    return typeof value === 'string' ? JSON.parse(value) : value;
  },

  route(auth) {
    if (!auth) return null;
    if (!(Number(auth.fleetId) > 0)) return null;
    return ['owner', 'manager'].includes(auth.role) ? 'Fleet' : null;
  },

  async open() {
    this.role = null;
    const token = appsmith.store.authSession?.token;
    await removeValue('auth');
    if (token) {
      try {
        const result = this.payload(await getCurrentSession.run());
        if (result?.ok === true && this.route(result.auth) === 'Fleet' &&
            Date.parse(result.expiresAt) > Date.now() &&
            appsmith.store.authSession?.token === token) {
          await storeValue('auth', result.auth, false);
          this.role = result.auth.role;
          return true;
        }
        if (appsmith.store.authSession?.token !== token) return false;
        await removeValue('authSession');
      } catch (e) {
        showAlert('Не удалось проверить сессию. Повторите вход.', 'error');
      }
    }
    await navigateTo('Login', {}, 'SAME_WINDOW');
    return false;
  },

  async logout() {
    if (this.busy) return false;
    this.busy = true;
    try {
      if (appsmith.store.authSession?.token) {
        const result = this.payload(await revokeSession.run());
        if (result?.ok !== true) throw new Error('SESSION_REVOKE_FAILED');
      }
      this.role = null;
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
