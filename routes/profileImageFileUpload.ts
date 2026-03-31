/*
 * Copyright (c) 2014-2025 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 * Security: Added image buffer sanitization to prevent polyglot file upload bypass (CWE-434)
 */

import fs from 'node:fs/promises'
import { type Request, type Response, type NextFunction } from 'express'
import fileType from 'file-type'

import logger from '../lib/logger'
import * as utils from '../lib/utils'
import { UserModel } from '../models/user'
import * as security from '../lib/insecurity'

/**
 * Sanitizes an image buffer by truncating data after the image format's structural end marker.
 * This prevents polyglot file attacks where malicious code is appended after valid image data.
 */
function sanitizeImageBuffer (buffer: Buffer, mimeType: string): Buffer {
  if (mimeType === 'image/jpeg') {
    // JPEG files end with EOI marker: 0xFF 0xD9
    // Search from the end to find the last EOI marker
    for (let i = buffer.length - 1; i >= 1; i--) {
      if (buffer[i - 1] === 0xFF && buffer[i] === 0xD9) {
        return buffer.subarray(0, i + 1)
      }
    }
  } else if (mimeType === 'image/png') {
    // PNG files end with IEND chunk: 4-byte length (00000000) + "IEND" (4 bytes) + 4-byte CRC
    // Search for the IEND chunk type signature: 0x49 0x45 0x4E 0x44
    for (let i = buffer.length - 8; i >= 4; i--) {
      if (buffer[i] === 0x49 && buffer[i + 1] === 0x45 && buffer[i + 2] === 0x4E && buffer[i + 3] === 0x44) {
        // End position is after the IEND type (4 bytes) + CRC (4 bytes)
        const endPos = i + 4 + 4
        if (endPos <= buffer.length) {
          return buffer.subarray(0, endPos)
        }
      }
    }
  } else if (mimeType === 'image/gif') {
    // GIF files end with trailer byte: 0x3B
    // Search from end to find the GIF trailer
    for (let i = buffer.length - 1; i >= 0; i--) {
      if (buffer[i] === 0x3B) {
        return buffer.subarray(0, i + 1)
      }
    }
  }

  // For other image types or if no end marker found, return the buffer as-is
  // since the format validation already passed.
  return buffer
}

export function profileImageFileUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const file = req.file
    const buffer = file?.buffer
    if (buffer === undefined) {
      res.status(500)
      next(new Error('Illegal file type'))
      return
    }
    const uploadedFileType = await fileType.fromBuffer(buffer)
    if (uploadedFileType === undefined) {
      res.status(500)
      next(new Error('Illegal file type'))
      return
    }
    if (uploadedFileType === null || !utils.startsWith(uploadedFileType.mime, 'image')) {
      res.status(415)
      next(new Error(`Profile image upload does not accept this file type${uploadedFileType ? (': ' + uploadedFileType.mime) : '.'}`))
      return
    }
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    // Sanitize the image buffer to strip any data appended after the image end marker (polyglot payload defense)
    const sanitizedBuffer = sanitizeImageBuffer(buffer, uploadedFileType.mime)
    const filePath = `frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${uploadedFileType.ext}`
    try {
      await fs.writeFile(filePath, sanitizedBuffer)
    } catch (err) {
      logger.warn('Error writing file: ' + (err instanceof Error ? err.message : String(err)))
    }

    try {
      const user = await UserModel.findByPk(loggedInUser.data.id)
      if (user != null) {
        await user.update({ profileImage: `assets/public/images/uploads/${loggedInUser.data.id}.${uploadedFileType.ext}` })
      }
    } catch (error) {
      next(error)
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
