<template>
  <slot />
  <Toaster rich-colors position="top-right" :offset="16" />
</template>

<script setup lang="ts">
import { onMounted } from "vue";
import { Toaster } from "vue-sonner";
import "vue-sonner/style.css";
import "./tailwind.css";
import { captureSourceTag } from "@/lib/source-tag";

onMounted(captureSourceTag);
</script>
