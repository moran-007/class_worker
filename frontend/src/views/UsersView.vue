<template>
  <el-card shadow="never" class="data-card">
    <template #header>
      <div class="card-header">
        <div>
          <strong>账号权限</strong>
          <p>超级管理员统一分配账号角色，角色内置细分权限点</p>
        </div>
        <div class="toolbar">
          <el-button @click="openCreate"><el-icon><Plus /></el-icon>新增</el-button>
          <el-button type="primary" @click="loadData"><el-icon><Refresh /></el-icon>刷新</el-button>
        </div>
      </div>
    </template>
    <el-table v-loading="loading" :data="items" class="pretty-table" empty-text="暂无账号">
      <el-table-column prop="username" label="账号" min-width="120" />
      <el-table-column prop="display_name" label="名称" min-width="120" />
      <el-table-column label="角色" width="150">
        <template #default="{ row }">{{ row.role_label || roleText(row.role) }}</template>
      </el-table-column>
      <el-table-column prop="teacher_name" label="关联教师" width="120" />
      <el-table-column label="状态" width="100">
        <template #default="{ row }">
          <el-tag :type="row.status === 'active' ? 'success' : 'warning'" effect="light" round>
            {{ row.status === 'active' ? '启用' : '停用' }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="last_login_at" label="最近登录" min-width="160" />
      <el-table-column label="操作" width="90" fixed="right">
        <template #default="{ row }">
          <el-button link type="primary" @click="openEdit(row)">编辑</el-button>
        </template>
      </el-table-column>
    </el-table>
  </el-card>

  <el-dialog v-model="dialogVisible" :title="editingId ? '编辑账号' : '新增账号'" width="680px">
    <el-form ref="formRef" :model="form" :rules="rules" label-position="top" class="dialog-form two-col">
      <el-form-item label="登录账号" prop="username"><el-input v-model="form.username" :disabled="Boolean(editingId)" /></el-form-item>
      <el-form-item label="显示名称" prop="display_name"><el-input v-model="form.display_name" /></el-form-item>
      <el-form-item :label="editingId ? '新密码' : '初始密码'" prop="password"><el-input v-model="form.password" type="password" show-password /></el-form-item>
      <el-form-item label="角色" prop="role">
        <el-select v-model="form.role">
          <el-option v-for="role in roleOptions" :key="role.value" :label="role.label" :value="role.value" />
        </el-select>
      </el-form-item>
      <el-form-item label="关联教师" prop="teacher_id">
        <el-select v-model="form.teacher_id" clearable>
          <el-option v-for="teacher in teachers" :key="teacher.id" :label="teacher.name" :value="teacher.id" />
        </el-select>
      </el-form-item>
      <el-form-item label="权限预览" class="form-wide">
        <div class="permission-preview">
          <div class="permission-note">{{ selectedRole?.note || '请选择角色查看权限范围' }}</div>
          <div class="permission-tags">
            <el-tag v-for="permission in previewPermissions" :key="permission.key" effect="light" round>
              {{ permission.label }}
            </el-tag>
          </div>
        </div>
      </el-form-item>
      <el-form-item label="状态">
        <el-select v-model="form.status">
          <el-option label="启用" value="active" />
          <el-option label="停用" value="inactive" />
        </el-select>
      </el-form-item>
      <el-form-item label="备注" class="form-wide"><el-input v-model="form.remark" type="textarea" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="dialogVisible = false">取消</el-button>
      <el-button type="primary" :loading="saving" @click="saveUser">保存</el-button>
    </template>
  </el-dialog>
</template>

<script setup>
import { computed, nextTick, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api/http'
import { requiredRule, validateForm } from '../utils/validators'
import { confirmDanger } from '../utils/confirm'

const loading = ref(false)
const saving = ref(false)
const dialogVisible = ref(false)
const editingId = ref(null)
const formRef = ref(null)
const originalStatus = ref('')
const items = ref([])
const teachers = ref([])
const roleOptions = ref([])
const permissionCatalog = ref([])
const form = reactive(defaultForm())
const rules = {
  username: [requiredRule('请填写登录账号')],
  display_name: [requiredRule('请填写显示名称')],
  password: [{ validator: validatePassword, trigger: 'blur' }],
  role: [requiredRule('请选择角色')],
  teacher_id: [{ validator: validateTeacherLink, trigger: 'change' }]
}

const selectedRole = computed(() => roleOptions.value.find((role) => role.value === form.role))
const permissionLabelMap = computed(() => new Map(permissionCatalog.value.map((item) => [item.key, item.label])))
const previewPermissions = computed(() =>
  (selectedRole.value?.permissions || []).map((key) => ({
    key,
    label: permissionLabelMap.value.get(key) || key
  }))
)

onMounted(async () => {
  const [teacherData, permissionData] = await Promise.all([
    api.teachers({ status: 'active' }),
    api.permissions()
  ])
  teachers.value = teacherData.items
  roleOptions.value = permissionData.roles
  permissionCatalog.value = permissionData.permissions
  await loadData()
})

function defaultForm() {
  return { username: '', display_name: '', password: '', role: 'academic_manager', status: 'active', teacher_id: null, remark: '' }
}

function resetForm(row = null) {
  Object.assign(form, defaultForm(), row || {}, { password: '' })
}

async function loadData() {
  loading.value = true
  try {
    const data = await api.users()
    items.value = data.items
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editingId.value = null
  originalStatus.value = ''
  resetForm()
  dialogVisible.value = true
  nextTick(() => formRef.value?.clearValidate())
}

function openEdit(row) {
  editingId.value = row.id
  originalStatus.value = row.status
  resetForm(row)
  dialogVisible.value = true
  nextTick(() => formRef.value?.clearValidate())
}

async function saveUser() {
  const valid = await validateForm(formRef)
  if (!valid) return
  if (editingId.value && originalStatus.value === 'active' && form.status === 'inactive') {
    try {
      await confirmDanger('停用后该账号将无法登录系统。确认停用？', '停用账号')
    } catch {
      return
    }
  }
  saving.value = true
  try {
    if (editingId.value) await api.updateUser(editingId.value, form)
    else await api.createUser(form)
    ElMessage.success('账号已保存')
    dialogVisible.value = false
    await loadData()
  } finally {
    saving.value = false
  }
}

function roleText(role) {
  return roleOptions.value.find((item) => item.value === role)?.label || role
}

function validatePassword(_rule, value, callback) {
  const text = String(value || '').trim()
  if (!editingId.value && !text) {
    callback(new Error('请设置初始密码'))
    return
  }
  if (text && text.length < 6) {
    callback(new Error('密码至少需要 6 位'))
    return
  }
  callback()
}

function validateTeacherLink(_rule, value, callback) {
  if (form.role === 'teacher' && !value) {
    callback(new Error('老师账号必须关联教师'))
    return
  }
  callback()
}
</script>
