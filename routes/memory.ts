/*
 * Copyright (c) 2014-2025 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { MemoryModel } from '../models/memory'
import { UserModel } from '../models/user'
import { authenticatedUsers } from '../lib/insecurity'

export function addMemory () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const record = {
      caption: req.body.caption,
      imagePath: 'assets/public/images/uploads/' + req.file?.filename,
      UserId: req.body.UserId
    }
    const memory = await MemoryModel.create(record)
    res.status(200).json({ status: 'success', data: memory })
  }
}

export function getMemories () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const loggedInUser = authenticatedUsers.from(req)
      const memories = await MemoryModel.findAll({ where: { UserId: loggedInUser?.data?.id }, include: [UserModel] })
      res.status(200).json({ status: 'success', data: memories })
    } catch (error) {
      res.status(401).json({ status: 'error', message: 'Unauthorized' })
    }
  }
}
