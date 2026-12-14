<?php declare(strict_types=1);

namespace Tests\Resources\Acl;

use Nette\Security\Resource;


abstract class BaseResource implements Resource
{
	public function getResourceId(): string
	{
		return static::class;
	}
}
