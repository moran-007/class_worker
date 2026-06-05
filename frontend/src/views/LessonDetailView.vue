<template>
  <div v-loading="loading" class="lesson-detail-page">
    <el-card shadow="never" class="data-card">
      <template #header>
        <div class="card-header">
          <div>
            <strong>{{ lesson?.class_name || '课程详情' }}</strong>
            <p>{{ lessonSubtitle }}</p>
          </div>
          <div class="toolbar">
            <el-button @click="backToLessons">返回课次</el-button>
            <el-button @click="router.push(`/lessons/${route.params.id}/attendance`)">进入签到</el-button>
            <el-button v-if="canManage" type="primary" :loading="saving" @click="saveDetail">保存详情</el-button>
          </div>
        </div>
      </template>

      <el-descriptions :column="4" border class="lesson-detail-meta">
        <el-descriptions-item label="上课日期">{{ lesson?.lesson_date || '-' }}</el-descriptions-item>
        <el-descriptions-item label="时间">{{ lessonTime }}</el-descriptions-item>
        <el-descriptions-item label="教师">{{ lesson?.teacher_name || '未指定' }}</el-descriptions-item>
        <el-descriptions-item label="课程类型">{{ lesson?.type_name || '-' }}</el-descriptions-item>
        <el-descriptions-item label="课程主题" :span="2">{{ lesson?.lesson_topic || '未设置主题' }}</el-descriptions-item>
        <el-descriptions-item label="教室">{{ lesson?.classroom || '-' }}</el-descriptions-item>
        <el-descriptions-item label="更新时间">{{ detailMeta }}</el-descriptions-item>
      </el-descriptions>

      <el-form ref="formRef" :model="form" :rules="rules" label-position="top" class="lesson-detail-form">
        <el-form-item label="本节课内容" prop="teaching_content" class="form-wide">
          <el-input
            v-model="form.teaching_content"
            type="textarea"
            :autosize="{ minRows: 5, maxRows: 10 }"
            placeholder="记录本节课讲解的知识点、项目步骤、练习内容等"
            :disabled="!canManage"
          />
        </el-form-item>
        <el-form-item label="教学目标" prop="learning_goal">
          <el-input
            v-model="form.learning_goal"
            type="textarea"
            :autosize="{ minRows: 4, maxRows: 8 }"
            placeholder="本节课希望学生掌握的目标"
            :disabled="!canManage"
          />
        </el-form-item>
        <el-form-item label="课堂表现">
          <el-input
            v-model="form.class_performance"
            type="textarea"
            :autosize="{ minRows: 4, maxRows: 8 }"
            placeholder="记录课堂整体表现、参与度、需要关注的问题"
            :disabled="!canManage"
          />
        </el-form-item>
        <el-form-item label="课后作业">
          <el-input
            v-model="form.homework"
            type="textarea"
            :autosize="{ minRows: 4, maxRows: 8 }"
            placeholder="布置给学生的作业或复习任务"
            :disabled="!canManage"
          />
        </el-form-item>
        <el-form-item label="下节安排">
          <el-input
            v-model="form.next_plan"
            type="textarea"
            :autosize="{ minRows: 4, maxRows: 8 }"
            placeholder="下节课主题、补充练习或衔接计划"
            :disabled="!canManage"
          />
        </el-form-item>
        <el-form-item label="资料与备注" class="form-wide">
          <el-input
            v-model="form.materials"
            type="textarea"
            :autosize="{ minRows: 3, maxRows: 7 }"
            placeholder="课件、素材、教具、链接或其他补充说明"
            :disabled="!canManage"
          />
        </el-form-item>
      </el-form>
    </el-card>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { api } from '../api/http'
import { requiredRule, validateForm } from '../utils/validators'
import { hasPermission } from '../utils/permissions'

const route = useRoute()
const router = useRouter()
const loading = ref(false)
const saving = ref(false)
const lesson = ref(null)
const user = ref(null)
const formRef = ref(null)
const form = reactive(blankDetail())
const detail = ref(blankDetail())
const rules = {
  teaching_content: [requiredRule('请填写本节课内容')],
  learning_goal: [requiredRule('请填写教学目标')]
}

const lessonSubtitle = computed(() => {
  if (!lesson.value) return '记录本节课内容、课堂表现、作业和下节安排'
  const teacher = lesson.value.teacher_name || '未指定教师'
  const topic = lesson.value.lesson_topic || '未设置主题'
  return `${lesson.value.lesson_date} ${lessonTime.value} / ${teacher} / ${topic}`
})

const lessonTime = computed(() => {
  const start = lesson.value?.start_time || '-'
  const end = lesson.value?.end_time || '-'
  return `${start}-${end}`
})

const detailMeta = computed(() => {
  if (!detail.value.updated_at) return '尚未保存'
  return `${detail.value.updated_at} / ${detail.value.updated_by || '未记录'}`
})

const canManage = computed(() => hasPermission(user.value, 'lesson_detail.manage'))

onMounted(async () => {
  await Promise.all([loadCurrentUser(), loadData()])
})

async function loadCurrentUser() {
  const data = await api.me()
  user.value = data.user
}

function blankDetail() {
  return {
    teaching_content: '',
    learning_goal: '',
    class_performance: '',
    homework: '',
    next_plan: '',
    materials: '',
    updated_by: '',
    updated_at: ''
  }
}

function applyDetail(nextDetail = {}) {
  Object.assign(form, blankDetail(), nextDetail)
  detail.value = { ...blankDetail(), ...nextDetail }
}

async function loadData() {
  loading.value = true
  try {
    const data = await api.lessonDetail(route.params.id)
    lesson.value = data.lesson
    applyDetail(data.detail)
  } finally {
    loading.value = false
  }
}

async function saveDetail() {
  if (!canManage.value) return
  const valid = await validateForm(formRef)
  if (!valid) return
  saving.value = true
  try {
    const data = await api.saveLessonDetail(route.params.id, {
      teaching_content: form.teaching_content,
      learning_goal: form.learning_goal,
      class_performance: form.class_performance,
      homework: form.homework,
      next_plan: form.next_plan,
      materials: form.materials
    })
    applyDetail(data.detail)
    ElMessage.success('课程详情已保存')
  } finally {
    saving.value = false
  }
}

function backToLessons() {
  router.push({
    path: '/lessons',
    query: lesson.value?.lesson_date ? { date: lesson.value.lesson_date } : {}
  })
}
</script>
