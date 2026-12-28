use std::net::IpAddr;

use crate::{Device, NodeInfo};

impl Device {
    /// 等待首份节点路由安装到数据面。未授权时不会收到路由，调用方可按启动期限设置超时。
    pub async fn wait_for_routes(&self) {
        self.routes.wait_for_routes().await;
    }

    /// 当前已安装默认路由的出口节点；未选择或选择失效时返回 `None`。
    pub fn active_exit_peer(&self) -> Option<NodeInfo> {
        self.routes.active_exit_peer()
    }

    /// 判断数据面能否将目标地址路由到某个节点，不探测对端连通性。
    pub fn installed_route_covers(&self, ip: IpAddr) -> bool {
        self.routes.installed_route_covers(ip)
    }
}
