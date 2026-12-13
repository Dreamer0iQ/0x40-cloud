import api from '../api/axios';
import type {
    AdminStats,
    AdminUserInfo,
    UpdateAdminUserRequest,
    SystemSettings,
    UpdateSystemSettingsRequest,
} from '../types/auth';

export const adminService = {
    getStats: async (): Promise<AdminStats> => {
        const response = await api.get<AdminStats>('/admin/stats');
        return response.data;
    },

    getUsers: async (): Promise<AdminUserInfo[]> => {
        const response = await api.get<{ users: AdminUserInfo[] }>('/admin/users');
        return response.data.users || [];
    },

    updateUser: async (id: number, data: UpdateAdminUserRequest): Promise<AdminUserInfo> => {
        const response = await api.patch<AdminUserInfo>(`/admin/users/${id}`, data);
        return response.data;
    },

    deleteUser: async (id: number): Promise<void> => {
        await api.delete(`/admin/users/${id}`);
    },

    getSettings: async (): Promise<SystemSettings> => {
        const response = await api.get<SystemSettings>('/admin/settings');
        return response.data;
    },

    updateSettings: async (data: UpdateSystemSettingsRequest): Promise<SystemSettings> => {
        const response = await api.patch<SystemSettings>('/admin/settings', data);
        return response.data;
    },
};
