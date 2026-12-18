# 局外平台服 (灵铳镇地宫)

- **上游零侵入同步**：运行 `../tools/sync-xuanming-upstream.ps1` 将 `https://github.com/luyuan-cpp/xuanming-server-mmo` 接入 `upstream/`。
- **硬性隔离规则**：禁止修改 `upstream/` 内任何原有文件；本项目新增局外业务（账号票据、良心商城 SKU 零数值校验、1 局试穿、8.5 折缺口礼盒、好友外观赠礼与黑卡退款回收位图、永不过期游历手记、6 位分享码自定义 PVE 模板、真实渠道验单 `DAO_AUTH_MODE` / `DAO_PAY_MODE` 开关）一律写在 `game-ext/`。
- **WebGL 与 Unity 兼容**：全接口开启 CORS 预检放行，返回 `JsonUtility` 兼容的扁平数组结构。